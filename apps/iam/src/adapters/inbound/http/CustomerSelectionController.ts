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

import { Body, Controller, Get, Inject, Post, Req, Res } from '@nestjs/common';
import type { CancelCustomerSelectionContextService } from '../../../application/customer-selection/CancelCustomerSelectionContextService';
import type { ConfirmCustomerSelectionService } from '../../../application/customer-selection/ConfirmCustomerSelectionService';
import type { ListCustomerSelectionOptionsService } from '../../../application/customer-selection/ListCustomerSelectionOptionsService';
import type { ClockPort } from '../../../application/ports/ClockPort';
import { COMMON_DI_TOKENS, IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import type { HumanHttpConfiguration } from '../../outbound/config/HumanHttpConfiguration';
import {
    OPAQUE_VALUE_PATTERN,
    REFRESH_COOKIE,
    SELECTION_BINDING_COOKIE,
    SELECTION_TICKET_COOKIE,
    buildCookie,
    buildExpiredSelectionCookies,
    cookieLifetimeSeconds,
    hasAllowedOrigin,
    hasJsonContentType,
    readQuery,
    readSingleOpaqueCookie,
    sendJson,
    setNoStoreHeaders,
    type HttpReply,
    type HttpRequest,
} from './HumanHttpSupport';

const MAX_PAGE_NUMBER = 1_000_000;
const MAX_PAGE_SIZE = 100;
const REFRESH_COOKIE_MAX_AGE_CAP_SECONDS = 400 * 24 * 60 * 60;

const UNAVAILABLE = Object.freeze({ error: 'unavailable' });
const SELECTION_UNAVAILABLE = Object.freeze({ error: 'selection-unavailable' });

/**
 * Pending customer selection for a browser that just completed OIDC. The ticket and its independent browser
 * binding travel only in Strict, HttpOnly cookies; mutations additionally require the exact configured Origin
 * and a JSON body, so a cross-site page can neither read the list nor confirm or cancel.
 */
@Controller('auth/customer-selection')
export class CustomerSelectionController {
    constructor(
        @Inject(IAM_DI_TOKENS.HUMAN_HTTP_CONFIGURATION) private readonly configuration: HumanHttpConfiguration | null,
        @Inject(IAM_DI_TOKENS.CUSTOMER_SELECTION_LISTER) private readonly lister: ListCustomerSelectionOptionsService | null,
        @Inject(IAM_DI_TOKENS.CUSTOMER_SELECTION_CONFIRMER) private readonly confirmer: ConfirmCustomerSelectionService | null,
        @Inject(IAM_DI_TOKENS.CUSTOMER_SELECTION_CANCELLER)
        private readonly canceller: CancelCustomerSelectionContextService | null,
        @Inject(COMMON_DI_TOKENS.CLOCK) private readonly clock: ClockPort
    ) {}

    @Get()
    list(@Req() request: HttpRequest, @Res() reply: HttpReply): HttpReply {
        setNoStoreHeaders(reply);

        if (this.configuration === null || this.lister === null) {
            return sendJson(reply, 503, UNAVAILABLE);
        }

        const credentials = this.readCredentials(request);
        const page = readPageRequest(request.query);

        if (page === undefined) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        if (credentials === undefined) {
            return sendJson(reply, 401, SELECTION_UNAVAILABLE);
        }

        try {
            const result = this.lister.execute({ ...credentials, ...page, auditContext: { origin: 'http' } });

            if (result.status === 'listed') {
                return sendJson(reply, 200, result.page);
            }

            reply.header('Set-Cookie', buildExpiredSelectionCookies());
            return sendJson(reply, 401, SELECTION_UNAVAILABLE);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE);
        }
    }

    @Post('confirm')
    confirm(@Req() request: HttpRequest, @Body() body: unknown, @Res() reply: HttpReply): HttpReply | Promise<HttpReply> {
        setNoStoreHeaders(reply);

        const rejection = this.rejectUnsafeMutation(request, reply);

        if (rejection !== undefined) {
            return rejection;
        }

        if (this.confirmer === null) {
            return sendJson(reply, 503, UNAVAILABLE);
        }

        const customerId = readConfirmationBody(body);

        if (customerId === null) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        const credentials = this.readCredentials(request);

        if (credentials === undefined) {
            return sendJson(reply, 401, SELECTION_UNAVAILABLE);
        }

        return this.runConfirmation(this.confirmer, credentials, customerId, reply);
    }

    @Post('cancel')
    cancel(@Req() request: HttpRequest, @Body() body: unknown, @Res() reply: HttpReply): HttpReply {
        setNoStoreHeaders(reply);

        const rejection = this.rejectUnsafeMutation(request, reply);

        if (rejection !== undefined) {
            return rejection;
        }

        if (this.canceller === null) {
            return sendJson(reply, 503, UNAVAILABLE);
        }

        if (!isEmptyObject(body)) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        const credentials = this.readCredentials(request);

        if (credentials === undefined) {
            return sendJson(reply, 401, SELECTION_UNAVAILABLE);
        }

        try {
            const result = this.canceller.execute({ ...credentials, auditContext: { origin: 'http' } });

            reply.header('Set-Cookie', buildExpiredSelectionCookies());

            return result.status === 'cancelled'
                ? reply.code(204).send()
                : sendJson(reply, 401, SELECTION_UNAVAILABLE);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE);
        }
    }

    private async runConfirmation(
        confirmer: ConfirmCustomerSelectionService,
        credentials: Readonly<{ ticket: string; browserBindingToken: string }>,
        customerId: string | undefined,
        reply: HttpReply
    ): Promise<HttpReply> {
        try {
            const result = await confirmer.execute({
                ...credentials,
                ...(customerId === undefined ? {} : { customerId }),
                auditContext: { origin: 'http' },
            });

            if (result.status === 'confirmed') {
                const lifetime = cookieLifetimeSeconds(
                    result.value.refreshCredentialExpiresAtMs,
                    this.clock,
                    REFRESH_COOKIE_MAX_AGE_CAP_SECONDS
                );

                if (lifetime === undefined || !OPAQUE_VALUE_PATTERN.test(result.value.refreshCredential)) {
                    return sendJson(reply, 503, UNAVAILABLE);
                }

                // The access token belongs in the SPA's memory only; the refresh credential never leaves its cookie.
                reply.header('Set-Cookie', [
                    buildCookie(REFRESH_COOKIE, result.value.refreshCredential, lifetime, 'Strict'),
                    ...buildExpiredSelectionCookies(),
                ]);
                return sendJson(reply, 200, {
                    accessToken: result.value.accessToken,
                    accessTokenExpiresAtMs: result.value.accessTokenExpiresAtMs,
                });
            }

            if (result.status === 'selection-required') {
                return sendJson(reply, 200, { status: 'selection-required', options: result.options });
            }

            if (result.reasonCode === 'selection-context-unavailable') {
                reply.header('Set-Cookie', buildExpiredSelectionCookies());
                return sendJson(reply, 401, SELECTION_UNAVAILABLE);
            }

            return sendJson(reply, 403, { error: 'selection-denied' });
        } catch {
            return sendJson(reply, 503, UNAVAILABLE);
        }
    }

    /** Origin first, then media type, before any credential is read or any service is called. */
    private rejectUnsafeMutation(request: HttpRequest, reply: HttpReply): HttpReply | undefined {
        if (this.configuration === null) {
            return sendJson(reply, 503, UNAVAILABLE);
        }

        if (!hasAllowedOrigin(request, this.configuration)) {
            return sendJson(reply, 403, { error: 'origin-not-allowed' });
        }

        return hasJsonContentType(request) ? undefined : sendJson(reply, 415, { error: 'unsupported-media-type' });
    }

    private readCredentials(
        request: HttpRequest
    ): Readonly<{ ticket: string; browserBindingToken: string }> | undefined {
        const ticket = readSingleOpaqueCookie(request.headers.cookie, SELECTION_TICKET_COOKIE);
        const browserBindingToken = readSingleOpaqueCookie(request.headers.cookie, SELECTION_BINDING_COOKIE);

        return ticket === undefined || browserBindingToken === undefined ? undefined : { ticket, browserBindingToken };
    }
}

/** `{}` or `{ customerId: string }`; anything else is `null`. `undefined` means automatic confirmation. */
const readConfirmationBody = (body: unknown): string | undefined | null => {
    if (!isPlainObject(body)) {
        return null;
    }

    const keys = Object.keys(body);

    if (keys.length === 0) {
        return undefined;
    }

    return keys.length === 1 && keys[0] === 'customerId' && typeof body.customerId === 'string' && body.customerId.length > 0
        ? body.customerId
        : null;
};

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
    value !== null && typeof value === 'object' && !Array.isArray(value);

const isEmptyObject = (value: unknown): boolean => isPlainObject(value) && Object.keys(value).length === 0;

/** `undefined` for an invalid page request; otherwise only the integer parameters that were supplied. */
const readPageRequest = (query: unknown): Readonly<{ page?: number; page_size?: number }> | undefined => {
    const parameters = readQuery(query) ?? {};
    const keys = Object.keys(parameters);

    if (keys.some(key => key !== 'page' && key !== 'page_size')) {
        return undefined;
    }

    const page = readBoundedInteger(parameters.page, MAX_PAGE_NUMBER);
    const pageSize = readBoundedInteger(parameters.page_size, MAX_PAGE_SIZE);

    return page === null || pageSize === null
        ? undefined
        : Object.freeze({
              ...(page === undefined ? {} : { page }),
              ...(pageSize === undefined ? {} : { page_size: pageSize }),
          });
};

/** `undefined` when absent, `null` when present but not an integer in `1..max`. */
const readBoundedInteger = (value: unknown, max: number): number | undefined | null => {
    if (value === undefined) {
        return undefined;
    }

    if (typeof value !== 'string' || !/^[1-9][0-9]{0,8}$/.test(value)) {
        return null;
    }

    const parsed = Number(value);

    return parsed <= max ? parsed : null;
};
