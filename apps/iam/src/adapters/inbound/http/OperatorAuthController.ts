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
import { authenticationContracts } from '../../../contracts/http/AuthenticationHttpContract';
import { ApiContract } from '../../../contracts/http/HttpOperationContract';
import { operatorSessionContracts } from '../../../contracts/http/SessionHttpContract';
import { KeycloakHumanLoginCallbackError } from '../../../application/authentication/CompleteKeycloakHumanLoginCallbackService';
import { OidcProviderUnavailableError } from '../../../application/ports/OidcProviderUnavailableError';
import type { KeycloakOperatorLoginFlowPort } from '../../../application/operator-sessions/CompleteKeycloakOperatorLoginFlowService';
import type { LogoutOperatorSessionService } from '../../../application/operator-sessions/LogoutOperatorSessionService';
import type { RefreshOperatorSessionService } from '../../../application/operator-sessions/RefreshOperatorSessionService';
import type { ClockPort } from '../../../application/ports/ClockPort';
import { COMMON_DI_TOKENS, IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import type { HumanHttpConfiguration } from '../../outbound/config/HumanHttpConfiguration';
import {
    OPAQUE_VALUE_PATTERN,
    PROVIDER_RETRY_AFTER_SECONDS,
    OPERATOR_REFRESH_COOKIE,
    UNAVAILABLE_BODY as UNAVAILABLE_JSON,
    buildCookie,
    buildExpiredCookie,
    buildExpiredLoginBindingCookie,
    buildLoginBindingCookie,
    cookieLifetimeSeconds,
    hasInvalidScalarParameter,
    isEmptyObject,
    loginBindingCookieName,
    readBearerToken,
    readQuery,
    readSingleOpaqueCookie,
    readSingleString,
    rejectUnsafeMutation,
    sendJson,
    sendText,
    sendUnauthenticated,
    setNoStoreHeaders,
    type HttpReply,
    type HttpRequest,
} from './HumanHttpSupport';

const UNAVAILABLE_TEXT = 'Authentication is unavailable.';
const CALLBACK_FAILURE_BODY = 'Authentication could not be completed. Restart the sign-in flow.';
const REFRESH_COOKIE_MAX_AGE_CAP_SECONDS = 400 * 24 * 60 * 60;
const INVALID_REQUEST = Object.freeze({ error: 'invalid-request' });
const REFRESH_UNAVAILABLE = Object.freeze({ error: 'refresh-unavailable' });

/**
 * Platform-operator sign-in and session lifecycle on a dedicated operator Keycloak connection. The callback
 * creates a global operator session but, like the human callback, never returns a credential in a URL or body:
 * it sets the Strict refresh cookie and redirects to the operator console, whose SPA obtains its in-memory access
 * token through `refresh`. A caller who authenticates but holds no active operator binding gets the same generic
 * failure as any other callback problem, so the route reveals nothing about who is an operator. Every
 * unconfigured or failing dependency answers a generic 503 without reflecting provider output.
 */
@Controller('operator/auth')
export class OperatorAuthController {
    constructor(
        @Inject(IAM_DI_TOKENS.KEYCLOAK_OPERATOR_LOGIN_FLOW) private readonly flow: KeycloakOperatorLoginFlowPort | null,
        @Inject(IAM_DI_TOKENS.OPERATOR_LOGIN_SIGNED_IN_PATH) private readonly signedInPath: string | null,
        @Inject(IAM_DI_TOKENS.HUMAN_HTTP_CONFIGURATION) private readonly configuration: HumanHttpConfiguration | null,
        @Inject(IAM_DI_TOKENS.OPERATOR_SESSION_REFRESHER) private readonly refresher: RefreshOperatorSessionService | null,
        @Inject(IAM_DI_TOKENS.OPERATOR_SESSION_LOGOUT) private readonly logoutService: LogoutOperatorSessionService | null,
        @Inject(COMMON_DI_TOKENS.CLOCK) private readonly clock: ClockPort
    ) {}

    @Get('login/start')
    @ApiContract(authenticationContracts.operatorLoginStart)
    start(@Res() reply: HttpReply): HttpReply {
        setNoStoreHeaders(reply);

        if (this.flow === null || this.configuration === null || this.signedInPath === null) {
            return sendText(reply, 503, UNAVAILABLE_TEXT);
        }

        try {
            const started = this.flow.startAuthorization();
            const state = new URL(started.authorizationUrl).searchParams.get('state');

            if (
                state === null ||
                !OPAQUE_VALUE_PATTERN.test(state) ||
                !OPAQUE_VALUE_PATTERN.test(started.browserBindingToken)
            ) {
                return sendText(reply, 503, UNAVAILABLE_TEXT);
            }

            reply.header('Set-Cookie', buildLoginBindingCookie(state, started.browserBindingToken));
            return reply.code(302).header('Location', started.authorizationUrl).send();
        } catch {
            return sendText(reply, 503, UNAVAILABLE_TEXT);
        }
    }

    @Get('login/callback')
    @ApiContract(authenticationContracts.operatorLoginCallback)
    async callback(@Req() request: HttpRequest, @Res() reply: HttpReply): Promise<HttpReply> {
        setNoStoreHeaders(reply);

        if (this.flow === null || this.configuration === null || this.signedInPath === null) {
            return sendText(reply, 503, UNAVAILABLE_TEXT);
        }

        const query = readQuery(request.query);
        const state = readSingleString(query?.state);
        const stateIsValid = state !== undefined && OPAQUE_VALUE_PATTERN.test(state);
        const bindingToken = stateIsValid
            ? readSingleOpaqueCookie(request.headers.cookie, loginBindingCookieName(state))
            : undefined;
        // The binding is single use and always cleared, whatever the outcome.
        const cookies: string[] = stateIsValid ? [buildExpiredLoginBindingCookie(state)] : [];

        try {
            const issuer = readSingleString(query?.iss);
            const code = readSingleString(query?.code);
            const providerError = readSingleString(query?.error);

            if (
                !stateIsValid ||
                bindingToken === undefined ||
                issuer === undefined ||
                hasInvalidScalarParameter(query, 'iss') ||
                hasInvalidScalarParameter(query, 'code') ||
                hasInvalidScalarParameter(query, 'error') ||
                (code === undefined) === (providerError === undefined)
            ) {
                throw new KeycloakHumanLoginCallbackError();
            }

            const result = await this.flow.completeLogin({
                callback: {
                    state,
                    browserBindingToken: bindingToken,
                    authorizationResponseIssuer: issuer,
                    ...(code === undefined ? { providerError: true as const } : { code }),
                },
                auditContext: { origin: 'http' },
            });

            if (result.status === 'created') {
                const lifetime = cookieLifetimeSeconds(
                    result.value.refreshCredentialExpiresAtMs,
                    this.clock,
                    REFRESH_COOKIE_MAX_AGE_CAP_SECONDS
                );

                if (lifetime === undefined || !OPAQUE_VALUE_PATTERN.test(result.value.refreshCredential)) {
                    throw new Error('Unusable refresh credential.');
                }

                // The issued access token is deliberately dropped: no credential may travel in a redirect.
                cookies.push(buildCookie(OPERATOR_REFRESH_COOKIE, result.value.refreshCredential, lifetime, 'Strict'));
                return reply
                    .header('Set-Cookie', cookies)
                    .code(302)
                    .header('Location', `${this.configuration.publicOrigin}${this.signedInPath}`)
                    .send();
            }

            // Not an operator, stale proof or a denied creation: one generic answer, already audited by the creator.
            throw new KeycloakHumanLoginCallbackError();
        } catch (error) {
            if (stateIsValid) {
                reply.header('Set-Cookie', [buildExpiredLoginBindingCookie(state)]);
            }

            if (error instanceof OidcProviderUnavailableError) {
                // The provider, not the credential, failed: the code is spent, but a new sign-in may succeed shortly.
                reply.header('Retry-After', PROVIDER_RETRY_AFTER_SECONDS);
            }

            return error instanceof KeycloakHumanLoginCallbackError
                ? sendText(reply, 400, CALLBACK_FAILURE_BODY)
                : sendText(reply, 503, UNAVAILABLE_TEXT);
        }
    }

    @Post('refresh')
    @ApiContract(operatorSessionContracts.refresh)
    async refresh(@Req() request: HttpRequest, @Body() body: unknown, @Res() reply: HttpReply): Promise<HttpReply> {
        setNoStoreHeaders(reply);

        const rejection = rejectUnsafeMutation(request, reply, this.configuration);

        if (rejection !== undefined) {
            return rejection;
        }

        if (this.refresher === null) {
            return sendJson(reply, 503, UNAVAILABLE_JSON);
        }

        if (!isEmptyObject(body)) {
            return sendJson(reply, 400, INVALID_REQUEST);
        }

        const refreshCredential = readSingleOpaqueCookie(request.headers.cookie, OPERATOR_REFRESH_COOKIE);

        if (refreshCredential === undefined) {
            return sendJson(reply, 401, REFRESH_UNAVAILABLE);
        }

        try {
            const result = await this.refresher.execute({ refreshCredential, auditContext: { origin: 'http' } });

            if (result.status !== 'rotated') {
                // The cookie is left alone: a denial cannot tell a dead credential from a transient store failure.
                return sendJson(reply, 401, REFRESH_UNAVAILABLE);
            }

            const lifetime = cookieLifetimeSeconds(
                result.value.refreshCredentialExpiresAtMs,
                this.clock,
                REFRESH_COOKIE_MAX_AGE_CAP_SECONDS
            );

            if (lifetime === undefined || !OPAQUE_VALUE_PATTERN.test(result.value.refreshCredential)) {
                return sendJson(reply, 503, UNAVAILABLE_JSON);
            }

            reply.header('Set-Cookie', buildCookie(OPERATOR_REFRESH_COOKIE, result.value.refreshCredential, lifetime, 'Strict'));

            return sendJson(reply, 200, {
                accessToken: result.value.accessToken,
                accessTokenExpiresAtMs: result.value.accessTokenExpiresAtMs,
            });
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_JSON);
        }
    }

    @Post('logout')
    @ApiContract(operatorSessionContracts.logout)
    async logout(@Req() request: HttpRequest, @Body() body: unknown, @Res() reply: HttpReply): Promise<HttpReply> {
        setNoStoreHeaders(reply);

        const rejection = rejectUnsafeMutation(request, reply, this.configuration);

        if (rejection !== undefined) {
            return rejection;
        }

        if (this.logoutService === null) {
            return sendJson(reply, 503, UNAVAILABLE_JSON);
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
            reply.header('Set-Cookie', buildExpiredCookie(OPERATOR_REFRESH_COOKIE, 'Strict'));

            return result.status === 'logged-out' ? reply.code(204).send() : sendUnauthenticated(reply);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_JSON);
        }
    }
}
