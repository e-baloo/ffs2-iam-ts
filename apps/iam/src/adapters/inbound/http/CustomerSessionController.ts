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

import { Body, Controller, Inject, Post, Req, Res } from '@nestjs/common';
import type { ClockPort } from '../../../application/ports/ClockPort';
import { COMMON_DI_TOKENS, IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { LogoutCustomerSessionService } from '../../../application/sessions/LogoutCustomerSessionService';
import type { RefreshCustomerSessionService } from '../../../application/sessions/RefreshCustomerSessionService';
import type { SwitchCustomerSessionService } from '../../../application/sessions/SwitchCustomerSessionService';
import type { HumanHttpConfiguration } from '../../outbound/config/HumanHttpConfiguration';
import {
    REFRESH_COOKIE,
    UNAVAILABLE_BODY,
    buildCookie,
    buildExpiredCookie,
    cookieLifetimeSeconds,
    isEmptyObject,
    isPlainObject,
    readBearerToken,
    readSingleOpaqueCookie,
    OPAQUE_VALUE_PATTERN,
    rejectUnsafeMutation,
    sendJson,
    sendUnauthenticated,
    setNoStoreHeaders,
    type HttpReply,
    type HttpRequest,
} from './HumanHttpSupport';

const REFRESH_COOKIE_MAX_AGE_CAP_SECONDS = 400 * 24 * 60 * 60;
const MAX_CUSTOMER_ID_LENGTH = 64;

const INVALID_REQUEST = Object.freeze({ error: 'invalid-request' });
const REFRESH_UNAVAILABLE = Object.freeze({ error: 'refresh-unavailable' });

/**
 * Lifecycle of an established session. `refresh` is cookie-authenticated (the Strict refresh cookie, a JSON
 * body and the exact configured Origin); `logout` and `switch-customer` authenticate with the IAM access token
 * as a Bearer header and use the same Origin/media-type gate. The refresh credential only ever travels in its
 * cookie, and a new access token only in a response body.
 */
@Controller('auth')
export class CustomerSessionController {
    constructor(
        @Inject(IAM_DI_TOKENS.HUMAN_HTTP_CONFIGURATION) private readonly configuration: HumanHttpConfiguration | null,
        @Inject(IAM_DI_TOKENS.CUSTOMER_SESSION_REFRESHER) private readonly refresher: RefreshCustomerSessionService | null,
        @Inject(LogoutCustomerSessionService) private readonly logoutService: LogoutCustomerSessionService | null,
        @Inject(IAM_DI_TOKENS.CUSTOMER_SESSION_SWITCHER) private readonly switcher: SwitchCustomerSessionService | null,
        @Inject(COMMON_DI_TOKENS.CLOCK) private readonly clock: ClockPort
    ) {}

    @Post('refresh')
    async refresh(@Req() request: HttpRequest, @Body() body: unknown, @Res() reply: HttpReply): Promise<HttpReply> {
        setNoStoreHeaders(reply);

        const rejection = rejectUnsafeMutation(request, reply, this.configuration);

        if (rejection !== undefined) {
            return rejection;
        }

        if (this.refresher === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        if (!isEmptyObject(body)) {
            return sendJson(reply, 400, INVALID_REQUEST);
        }

        const refreshCredential = readSingleOpaqueCookie(request.headers.cookie, REFRESH_COOKIE);

        if (refreshCredential === undefined) {
            return sendJson(reply, 401, REFRESH_UNAVAILABLE);
        }

        try {
            const result = await this.refresher.execute({ refreshCredential, auditContext: { origin: 'http' } });

            if (result.status !== 'rotated') {
                // The cookie is left alone: a denial cannot tell a dead credential from a transient store failure.
                return sendJson(reply, 401, REFRESH_UNAVAILABLE);
            }

            return this.sendSessionTokens(reply, result.value);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    @Post('logout')
    async logout(@Req() request: HttpRequest, @Body() body: unknown, @Res() reply: HttpReply): Promise<HttpReply> {
        setNoStoreHeaders(reply);

        const rejection = rejectUnsafeMutation(request, reply, this.configuration);

        if (rejection !== undefined) {
            return rejection;
        }

        if (this.logoutService === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        if (!isEmptyObject(body)) {
            return sendJson(reply, 400, INVALID_REQUEST);
        }

        const accessToken = readBearerToken(request);

        if (accessToken === undefined) {
            return sendUnauthenticated(reply);
        }

        try {
            const result = await this.logoutService.execute({ accessToken, auditContext: { origin: 'http' } });

            // The browser asked to sign out, so it forgets its refresh cookie whatever the server could confirm.
            reply.header('Set-Cookie', buildExpiredCookie(REFRESH_COOKIE, 'Strict'));

            return result.status === 'logged-out' ? reply.code(204).send() : sendUnauthenticated(reply);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    @Post('switch-customer')
    async switchCustomer(@Req() request: HttpRequest, @Body() body: unknown, @Res() reply: HttpReply): Promise<HttpReply> {
        setNoStoreHeaders(reply);

        const rejection = rejectUnsafeMutation(request, reply, this.configuration);

        if (rejection !== undefined) {
            return rejection;
        }

        if (this.switcher === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        const targetCustomerId = readSwitchBody(body);

        if (targetCustomerId === undefined) {
            return sendJson(reply, 400, INVALID_REQUEST);
        }

        const accessToken = readBearerToken(request);

        if (accessToken === undefined) {
            return sendUnauthenticated(reply);
        }

        try {
            const result = await this.switcher.execute({
                accessToken,
                targetCustomerId,
                auditContext: { origin: 'http' },
            });

            if (result.status === 'switched') {
                // Prior sessions and refresh families are already revoked, so the new cookie replaces the old one.
                return this.sendSessionTokens(reply, result.value);
            }

            if (result.status === 'unchanged') {
                return sendJson(reply, 200, { status: 'unchanged' });
            }

            if (result.reasonCode === 'session-not-found') {
                return sendUnauthenticated(reply);
            }

            return result.reasonCode === 'invalid-command'
                ? sendJson(reply, 400, INVALID_REQUEST)
                : sendJson(reply, 403, { error: 'switch-denied' });
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    private sendSessionTokens(
        reply: HttpReply,
        value: Readonly<{
            accessToken: string;
            accessTokenExpiresAtMs: number;
            refreshCredential: string;
            refreshCredentialExpiresAtMs: number;
        }>
    ): HttpReply {
        const lifetime = cookieLifetimeSeconds(
            value.refreshCredentialExpiresAtMs,
            this.clock,
            REFRESH_COOKIE_MAX_AGE_CAP_SECONDS
        );

        if (lifetime === undefined || !OPAQUE_VALUE_PATTERN.test(value.refreshCredential)) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        reply.header('Set-Cookie', buildCookie(REFRESH_COOKIE, value.refreshCredential, lifetime, 'Strict'));

        return sendJson(reply, 200, {
            accessToken: value.accessToken,
            accessTokenExpiresAtMs: value.accessTokenExpiresAtMs,
        });
    }
}

/** Exactly `{ customerId: string }`; anything else is `undefined`. */
const readSwitchBody = (body: unknown): string | undefined => {
    if (!isPlainObject(body)) {
        return undefined;
    }

    const keys = Object.keys(body);

    return keys.length === 1 &&
        keys[0] === 'customerId' &&
        typeof body.customerId === 'string' &&
        body.customerId.length > 0 &&
        body.customerId.length <= MAX_CUSTOMER_ID_LENGTH
        ? body.customerId
        : undefined;
};
