/*
 * Copyright (c) 2026 FFS2 IP SAS. All rights reserved.
 * Proprietary and confidential.
 * Licensed under the FFS2 Commercial License.
 *
 * Use, reproduction, modification, distribution, or disclosure of this
 * source code, in whole or in part, is prohibited except under a valid
 * written commercial agreement with FFS2 IP SAS.
 *
 * See LICENSE.md for the full license terms.
 */

import { Body, Controller, Headers, Inject, Post, Res, type OnModuleInit } from '@nestjs/common';
import { HttpAdapterHost } from '@nestjs/core';
import { Transform } from 'node:stream';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import type { IssueMachineAccessTokenService } from '../../../application/machines/IssueMachineAccessTokenService';
import type { MachineTokenIssuanceDenialRecorderPort } from '../../../application/machines/RecordMachineTokenIssuanceDenialService';
import { ApiContract } from '../../../contracts/http/HttpOperationContract';
import { MACHINE_TOKEN_MAX_BODY_BYTES, machineTokenContracts } from '../../../contracts/http/MachineTokenHttpContract';
import { PROVIDER_RETRY_AFTER_SECONDS, sendJson, type HttpReply } from './HumanHttpSupport';

const TOKEN_PATH = '/oauth2/token';
const BASIC_CHALLENGE = 'Basic realm="iam-token", charset="UTF-8"';
const MAX_AUTHORIZATION_HEADER_LENGTH = 2048;
const FORM_MEDIA_TYPE = 'application/x-www-form-urlencoded';

type OAuthError =
    | 'invalid_request'
    | 'invalid_client'
    | 'invalid_scope'
    | 'invalid_target'
    | 'unsupported_grant_type'
    | 'temporarily_unavailable';

type FastifyLike = {
    addHook?: (name: 'preParsing', hook: PreParsingHook) => void;
};

type PreParsingHook = (
    request: { method: string; headers: Record<string, string | string[] | undefined>; url: string },
    reply: HttpReply,
    payload: NodeJS.ReadableStream,
    done: (error: Error | null, payload?: NodeJS.ReadableStream) => void
) => void;

/**
 * The OAuth 2.0 token endpoint for machine `client_credentials` (RFC 6749 §4.4, RFC 8707; ADR-091).
 *
 * It authenticates the client from HTTP Basic, takes one exact `resource` and the requested `scope` from a strict
 * form and answers either the token or an RFC 6749 §5.2 error with an `error` code only. Every answer, success or not,
 * is `no-store`. It exposes no business authorization: the token's PermissionIds are ceilings only.
 */
@Controller('oauth2')
export class MachineTokenController implements OnModuleInit {
    constructor(
        @Inject(IAM_DI_TOKENS.MACHINE_TOKEN_ISSUANCE_FLOW)
        private readonly issuance: IssueMachineAccessTokenService | null,
        @Inject(IAM_DI_TOKENS.MACHINE_TOKEN_DENIAL_RECORDER)
        private readonly denials: MachineTokenIssuanceDenialRecorderPort,
        private readonly httpAdapterHost: HttpAdapterHost
    ) {}

    /** Bounds the form body of this route only, before any parsing; the rest of the application keeps its limits. */
    onModuleInit(): void {
        const instance = this.httpAdapterHost.httpAdapter?.getInstance() as FastifyLike | undefined;

        instance?.addHook?.('preParsing', (request, reply, payload, done) => {
            if (request.method !== 'POST' || request.url.split('?')[0] !== TOKEN_PATH) {
                done(null, payload);
                return;
            }

            // Before the framework's own media-type check, so an unsupported type gets the OAuth body, not its 415.
            if (!isFormMediaType(request.headers['content-type'])) {
                sendError(reply, 400, 'invalid_request');
                this.denials.record('invalid-request');
                return;
            }

            const declared = Number(request.headers['content-length']);

            if (Number.isFinite(declared) && declared > MACHINE_TOKEN_MAX_BODY_BYTES) {
                sendError(reply, 400, 'invalid_request');
                this.denials.record('invalid-request');
                return;
            }

            // An undeclared length (chunked) is cut at the bound; the marker parameter makes the form fail the strict shape.
            let received = 0;
            let exceeded = false;
            const bounded = new Transform({
                transform(chunk: Buffer, _encoding, callback) {
                    received += chunk.length;
                    exceeded ||= received > MACHINE_TOKEN_MAX_BODY_BYTES;
                    callback(null, exceeded ? undefined : chunk);
                },
                flush(callback) {
                    callback(null, exceeded ? Buffer.from('&oversized=1') : undefined);
                },
            });

            done(null, payload.pipe(bounded));
        });
    }

    @Post('token')
    @ApiContract(machineTokenContracts.issue)
    async issue(
        @Body() body: unknown,
        @Headers('authorization') authorization: string | undefined,
        @Headers('content-type') contentType: string | undefined,
        @Res() reply: HttpReply
    ): Promise<HttpReply> {
        const issuance = this.issuance;

        if (issuance === null) {
            return sendError(reply, 503, 'temporarily_unavailable');
        }

        const form = readForm(body, contentType);

        if (form === undefined || form.grant_type === undefined) {
            this.denials.record('invalid-request');

            return sendError(reply, 400, 'invalid_request');
        }

        if (form.grant_type !== 'client_credentials') {
            return sendError(reply, 400, 'unsupported_grant_type');
        }

        if (form.resource === undefined || form.scope === undefined) {
            this.denials.record('invalid-request');

            return sendError(reply, 400, 'invalid_request');
        }

        const credentials = readBasicCredentials(authorization);

        if (credentials === undefined) {
            this.denials.record('invalid-client');

            return sendError(reply, 401, 'invalid_client');
        }

        const result = await issuance.execute({ credentials, resource: form.resource, scope: form.scope });

        switch (result.status) {
            case 'issued':
                return sendJson(withNoStore(reply), 200, {
                    access_token: result.accessToken,
                    token_type: result.tokenType,
                    expires_in: result.expiresIn,
                });
            case 'rejected':
                return result.error === 'invalid_client'
                    ? sendError(reply, 401, 'invalid_client')
                    : sendError(reply, 400, result.error);
            default:
                return sendError(reply, 503, 'temporarily_unavailable');
        }
    }
}

const isFormMediaType = (contentType: string | string[] | undefined): boolean =>
    typeof contentType === 'string' && contentType.split(';')[0]?.trim().toLowerCase() === FORM_MEDIA_TYPE;

type TokenForm = { readonly grant_type?: string; readonly resource?: string; readonly scope?: string };

/**
 * Accepts only a form of the known parameters, each at most once with a non-empty value: duplicates, other
 * parameters (credentials in the body included) and non-form bodies are `invalid_request`.
 */
const readForm = (body: unknown, contentType: string | undefined): TokenForm | undefined => {
    if (
        !isFormMediaType(contentType) ||
        body === null ||
        typeof body !== 'object' ||
        Array.isArray(body)
    ) {
        return undefined;
    }

    const record = body as Record<string, unknown>;

    for (const key of Object.keys(record)) {
        if (key !== 'grant_type' && key !== 'resource' && key !== 'scope') {
            return undefined;
        }

        if (!isNonEmptyString(record[key])) {
            return undefined;
        }
    }

    return {
        ...(record.grant_type === undefined ? {} : { grant_type: record.grant_type as string }),
        ...(record.resource === undefined ? {} : { resource: record.resource as string }),
        ...(record.scope === undefined ? {} : { scope: record.scope as string }),
    };
};

const isNonEmptyString = (value: unknown): value is string => typeof value === 'string' && value.length > 0;

/** RFC 6749 §2.3.1: `Basic base64(form-urlencode(id) ":" form-urlencode(secret))`. */
const readBasicCredentials = (
    header: string | undefined
): { clientIdentifier: string; clientSecret: string } | undefined => {
    if (header === undefined || header.length > MAX_AUTHORIZATION_HEADER_LENGTH) {
        return undefined;
    }

    const match = /^Basic ([A-Za-z0-9+/]+={0,2})$/i.exec(header);

    if (match === null) {
        return undefined;
    }

    try {
        const decoded = Buffer.from(match[1] as string, 'base64').toString('utf8');
        const separator = decoded.indexOf(':');

        if (separator < 1) {
            return undefined;
        }

        return {
            clientIdentifier: decodeFormComponent(decoded.slice(0, separator)),
            clientSecret: decodeFormComponent(decoded.slice(separator + 1)),
        };
    } catch {
        return undefined;
    }
};

const decodeFormComponent = (value: string): string => decodeURIComponent(value.replace(/\+/g, ' '));

const withNoStore = (reply: HttpReply): HttpReply => reply.header('Cache-Control', 'no-store').header('Pragma', 'no-cache');

const sendError = (reply: HttpReply, statusCode: 400 | 401 | 503, error: OAuthError): HttpReply => {
    withNoStore(reply);

    if (statusCode === 401) {
        reply.header('WWW-Authenticate', BASIC_CHALLENGE);
    }

    if (statusCode === 503) {
        reply.header('Retry-After', PROVIDER_RETRY_AFTER_SECONDS);
    }

    return sendJson(reply, statusCode, { error });
};
