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

import { Controller, Get, Inject, Req, Res } from '@nestjs/common';
import { authenticationContracts } from '../../../contracts/http/AuthenticationHttpContract';
import { ApiContract } from '../../../contracts/http/HttpOperationContract';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import {
    KeycloakBootstrapFlowUnavailableError,
    type KeycloakBootstrapFlowPort,
} from '../../../application/authentication/KeycloakBootstrapFlowPort';

const OIDC_BROWSER_COOKIE_PREFIX = '__Host-iam_oidc_';
const OIDC_OPAQUE_VALUE_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const OIDC_BROWSER_BINDING_COOKIE_MAX_AGE_SECONDS = 300;
const OIDC_CALLBACK_FAILURE_BODY = 'Authentication could not be completed. Restart the sign-in flow.';
const OIDC_CALLBACK_SUCCESS_BODY = 'Initial IAM operator bootstrap completed. You may close this window.';

type HttpRequest = {
    readonly query: unknown;
    readonly headers: { readonly cookie?: string | string[] };
};

type HttpReply = {
    code(statusCode: number): HttpReply;
    header(name: string, value: string): HttpReply;
    type(contentType: string): HttpReply;
    send(payload?: unknown): HttpReply;
};

@Controller('auth/oidc')
export class KeycloakBootstrapController {
    constructor(@Inject(IAM_DI_TOKENS.KEYCLOAK_BOOTSTRAP_FLOW) private readonly flow: KeycloakBootstrapFlowPort) {}

    @Get('start')
    @ApiContract(authenticationContracts.bootstrapStart)
    start(@Res() reply: HttpReply): HttpReply {
        setNoStoreHeaders(reply);

        try {
            const started = this.flow.startAuthorization();
            const state = new URL(started.authorizationUrl).searchParams.get('state');

            if (
                state === null ||
                !OIDC_OPAQUE_VALUE_PATTERN.test(state) ||
                !OIDC_OPAQUE_VALUE_PATTERN.test(started.browserBindingToken)
            ) {
                return reply.code(503).type('text/plain; charset=utf-8').send('Authentication is unavailable.');
            }

            const cookieName = getBrowserBindingCookieName(state);

            reply.header(
                'Set-Cookie',
                `${cookieName}=${started.browserBindingToken}; Path=/; Max-Age=${OIDC_BROWSER_BINDING_COOKIE_MAX_AGE_SECONDS}; HttpOnly; Secure; SameSite=Lax`
            );
            return reply.code(302).header('Location', started.authorizationUrl).send();
        } catch {
            return reply.code(503).type('text/plain; charset=utf-8').send('Authentication is unavailable.');
        }
    }

    @Get('callback')
    @ApiContract(authenticationContracts.bootstrapCallback)
    async callback(@Req() request: HttpRequest, @Res() reply: HttpReply): Promise<HttpReply> {
        setNoStoreHeaders(reply);

        const query = readQuery(request.query);
        const state = readSingleString(query?.state);
        const stateIsValid = state !== undefined && OIDC_OPAQUE_VALUE_PATTERN.test(state);
        const cookieName = stateIsValid ? getBrowserBindingCookieName(state) : undefined;
        const browserBindingToken = cookieName === undefined ? undefined : readSingleCookie(request.headers.cookie, cookieName);

        if (cookieName !== undefined) {
            reply.header('Set-Cookie', `${cookieName}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`);
        }

        try {
            const issuer = readSingleString(query?.iss);
            const code = readSingleString(query?.code);
            const providerError = readSingleString(query?.error);

            if (
                !stateIsValid ||
                browserBindingToken === undefined ||
                issuer === undefined ||
                hasInvalidScalarParameter(query, 'iss') ||
                hasInvalidScalarParameter(query, 'code') ||
                hasInvalidScalarParameter(query, 'error') ||
                (code === undefined) === (providerError === undefined)
            ) {
                throw new Error('Invalid callback.');
            }

            await this.flow.completeCallback({
                state,
                browserBindingToken,
                authorizationResponseIssuer: issuer,
                ...(code === undefined ? { providerError: true as const } : { code }),
            });

            return reply.code(200).type('text/plain; charset=utf-8').send(OIDC_CALLBACK_SUCCESS_BODY);
        } catch (error) {
            const statusCode = error instanceof KeycloakBootstrapFlowUnavailableError ? 503 : 400;

            return reply
                .code(statusCode)
                .type('text/plain; charset=utf-8')
                .send(statusCode === 503 ? 'Authentication is unavailable.' : OIDC_CALLBACK_FAILURE_BODY);
        }
    }
}

const setNoStoreHeaders = (reply: HttpReply): void => {
    reply
        .header('Cache-Control', 'no-store, max-age=0')
        .header('Pragma', 'no-cache')
        .header('Referrer-Policy', 'no-referrer')
        .header('X-Content-Type-Options', 'nosniff');
};

const getBrowserBindingCookieName = (state: string): string => `${OIDC_BROWSER_COOKIE_PREFIX}${state}`;

const readQuery = (value: unknown): Record<string, unknown> | undefined =>
    value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;

const readSingleString = (value: unknown): string | undefined =>
    typeof value === 'string' && value.length > 0 ? value : undefined;

const hasInvalidScalarParameter = (query: Record<string, unknown> | undefined, key: string): boolean =>
    query !== undefined && key in query && readSingleString(query[key]) === undefined;

const readSingleCookie = (cookieHeader: string | string[] | undefined, targetName: string): string | undefined => {
    if (typeof cookieHeader !== 'string') {
        return undefined;
    }

    const matches = cookieHeader
        .split(';')
        .map(part => part.trim())
        .filter(part => part.slice(0, part.indexOf('=')) === targetName);

    if (matches.length !== 1) {
        return undefined;
    }

    const separatorIndex = matches[0]?.indexOf('=') ?? -1;

    if (separatorIndex < 0) {
        return undefined;
    }

    const value = matches[0]?.slice(separatorIndex + 1);

    return value !== undefined && OIDC_OPAQUE_VALUE_PATTERN.test(value) ? value : undefined;
};
