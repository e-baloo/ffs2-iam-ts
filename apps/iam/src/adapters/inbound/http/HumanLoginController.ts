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
import { KeycloakHumanLoginCallbackError } from '../../../application/authentication/CompleteKeycloakHumanLoginCallbackService';
import { OidcProviderUnavailableError } from '../../../application/ports/OidcProviderUnavailableError';
import type { KeycloakHumanLoginFlowPort } from '../../../application/authentication/KeycloakHumanLoginFlowPort';
import type { ClockPort } from '../../../application/ports/ClockPort';
import { COMMON_DI_TOKENS, IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import type { HumanHttpConfiguration } from '../../outbound/config/HumanHttpConfiguration';
import {
    OPAQUE_VALUE_PATTERN,
    PROVIDER_RETRY_AFTER_SECONDS,
    buildCookie,
    buildExpiredLoginBindingCookie,
    buildLoginBindingCookie,
    cookieLifetimeSeconds,
    hasInvalidScalarParameter,
    loginBindingCookieName,
    readQuery,
    readSingleOpaqueCookie,
    readSingleString,
    redirectToApplicationPath,
    sendText,
    setNoStoreHeaders,
    REFRESH_COOKIE,
    SELECTION_BINDING_COOKIE,
    SELECTION_TICKET_COOKIE,
    type HttpReply,
    type HttpRequest,
} from './HumanHttpSupport';

const UNAVAILABLE_BODY = 'Authentication is unavailable.';
const CALLBACK_FAILURE_BODY = 'Authentication could not be completed. Restart the sign-in flow.';
/** Selection contexts live at most five minutes (CUSTOMER_SELECTION_CONTEXT_MAX_TTL_MS). */
const SELECTION_COOKIE_MAX_AGE_CAP_SECONDS = 300;
const REFRESH_COOKIE_MAX_AGE_CAP_SECONDS = 400 * 24 * 60 * 60;

/**
 * Ordinary human OIDC entry points. The callback never returns a credential in a URL or body: it sets cookies
 * and redirects to an SPA path. A signed-in browser then obtains its in-memory access token through refresh.
 * Every unconfigured or failing dependency answers a generic 503/400 without reflecting provider output.
 */
@Controller('auth/login')
export class HumanLoginController {
    constructor(
        @Inject(IAM_DI_TOKENS.KEYCLOAK_HUMAN_LOGIN_FLOW) private readonly flow: KeycloakHumanLoginFlowPort | null,
        @Inject(IAM_DI_TOKENS.HUMAN_HTTP_CONFIGURATION) private readonly configuration: HumanHttpConfiguration | null,
        @Inject(COMMON_DI_TOKENS.CLOCK) private readonly clock: ClockPort
    ) {}

    @Get('start')
    @ApiContract(authenticationContracts.humanLoginStart)
    start(@Res() reply: HttpReply): HttpReply {
        setNoStoreHeaders(reply);

        if (this.flow === null || this.configuration === null) {
            return sendText(reply, 503, UNAVAILABLE_BODY);
        }

        try {
            const started = this.flow.startAuthorization();
            const state = new URL(started.authorizationUrl).searchParams.get('state');

            if (
                state === null ||
                !OPAQUE_VALUE_PATTERN.test(state) ||
                !OPAQUE_VALUE_PATTERN.test(started.browserBindingToken)
            ) {
                return sendText(reply, 503, UNAVAILABLE_BODY);
            }

            reply.header('Set-Cookie', buildLoginBindingCookie(state, started.browserBindingToken));
            return reply.code(302).header('Location', started.authorizationUrl).send();
        } catch {
            return sendText(reply, 503, UNAVAILABLE_BODY);
        }
    }

    @Get('callback')
    @ApiContract(authenticationContracts.humanLoginCallback)
    async callback(@Req() request: HttpRequest, @Res() reply: HttpReply): Promise<HttpReply> {
        setNoStoreHeaders(reply);

        if (this.flow === null || this.configuration === null) {
            return sendText(reply, 503, UNAVAILABLE_BODY);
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

            if (result.status === 'confirmed') {
                const lifetime = cookieLifetimeSeconds(
                    result.value.refreshCredentialExpiresAtMs,
                    this.clock,
                    REFRESH_COOKIE_MAX_AGE_CAP_SECONDS
                );

                if (lifetime === undefined || !OPAQUE_VALUE_PATTERN.test(result.value.refreshCredential)) {
                    throw new Error('Unusable refresh credential.');
                }

                // The issued access token is deliberately dropped: no credential may travel in a redirect.
                cookies.push(buildCookie(REFRESH_COOKIE, result.value.refreshCredential, lifetime, 'Strict'));
                return reply
                    .header('Set-Cookie', cookies)
                    .code(302)
                    .header('Location', `${this.configuration.publicOrigin}${this.configuration.signedInPath}`)
                    .send();
            }

            if (result.status === 'selection-required') {
                const lifetime = cookieLifetimeSeconds(result.expiresAtMs, this.clock, SELECTION_COOKIE_MAX_AGE_CAP_SECONDS);

                if (
                    lifetime === undefined ||
                    !OPAQUE_VALUE_PATTERN.test(result.ticket) ||
                    !OPAQUE_VALUE_PATTERN.test(result.browserBindingToken)
                ) {
                    throw new Error('Unusable selection credentials.');
                }

                cookies.push(
                    buildCookie(SELECTION_TICKET_COOKIE, result.ticket, lifetime, 'Strict'),
                    buildCookie(SELECTION_BINDING_COOKIE, result.browserBindingToken, lifetime, 'Strict')
                );
                reply.header('Set-Cookie', cookies);
                return redirectToApplicationPath(reply, this.configuration, this.configuration.selectionPath);
            }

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
                : sendText(reply, 503, UNAVAILABLE_BODY);
        }
    }
}
