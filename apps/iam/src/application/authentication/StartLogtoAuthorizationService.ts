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

import type { ClockPort } from '../ports/ClockPort';
import type { OidcLoginTransactionPort } from '../ports/OidcLoginTransactionPort';

export const OIDC_LOGIN_TRANSACTION_TTL_MS = 5 * 60 * 1_000;
export const LOGTO_WEBAUTHN_ACR_REQUEST = 'urn:logto:acr:mfa';

export interface LogtoAuthorizationConfiguration {
    readonly connectionId: string;
    readonly issuer: string;
    readonly clientId: string;
    readonly authorizationEndpoint: string;
    readonly redirectUri: string;
    /** Explicitly enabled only for isolated loopback development providers. */
    readonly allowInsecureLocalhost: boolean;
}

export interface StartedLogtoAuthorization {
    readonly authorizationUrl: string;
    /** Set by the future HTTP boundary as Secure, HttpOnly, SameSite=Lax. */
    readonly browserBindingToken: string;
    readonly expiresAtMs: number;
}

/** Starts one server-bound Authorization Code + PKCE transaction; no endpoint or token exchange is exposed here. */
export class StartLogtoAuthorizationService {
    private readonly authorizationEndpoint: URL;

    constructor(
        private readonly configuration: LogtoAuthorizationConfiguration,
        private readonly transactions: OidcLoginTransactionPort,
        private readonly clock: ClockPort
    ) {
        this.authorizationEndpoint = validateConfiguration(configuration);
    }

    execute(): StartedLogtoAuthorization {
        const nowMs = this.clock.now() * 1_000;
        const expiresAtMs = nowMs + OIDC_LOGIN_TRANSACTION_TTL_MS;

        if (!Number.isSafeInteger(nowMs) || nowMs < 0 || !Number.isSafeInteger(expiresAtMs)) {
            throw new RangeError('OIDC login transaction time is invalid.');
        }

        const begun = this.transactions.begin(
            Object.freeze({
                connectionId: this.configuration.connectionId,
                issuer: this.configuration.issuer,
                clientId: this.configuration.clientId,
                redirectUri: this.configuration.redirectUri,
                createdAtMs: nowMs,
                expiresAtMs,
            }),
            nowMs
        );

        const authorizationUrl = new URL(this.authorizationEndpoint);
        authorizationUrl.searchParams.set('client_id', this.configuration.clientId);
        authorizationUrl.searchParams.set('redirect_uri', this.configuration.redirectUri);
        authorizationUrl.searchParams.set('response_type', 'code');
        authorizationUrl.searchParams.set('scope', 'openid');
        authorizationUrl.searchParams.set('state', begun.state);
        authorizationUrl.searchParams.set('nonce', begun.nonce);
        authorizationUrl.searchParams.set('code_challenge', begun.codeChallenge);
        authorizationUrl.searchParams.set('code_challenge_method', 'S256');
        authorizationUrl.searchParams.set('acr_values', LOGTO_WEBAUTHN_ACR_REQUEST);
        authorizationUrl.searchParams.set('prompt', 'login');
        authorizationUrl.searchParams.set('max_age', '0');

        return Object.freeze({
            authorizationUrl: authorizationUrl.toString(),
            browserBindingToken: begun.browserBindingToken,
            expiresAtMs,
        });
    }
}

const validateConfiguration = (configuration: LogtoAuthorizationConfiguration): URL => {
    if (
        configuration.connectionId.length === 0 ||
        configuration.connectionId !== configuration.connectionId.trim() ||
        configuration.connectionId.length > 128 ||
        configuration.clientId.length === 0 ||
        configuration.clientId !== configuration.clientId.trim() ||
        typeof configuration.allowInsecureLocalhost !== 'boolean'
    ) {
        throw new TypeError('Logto authorization configuration is invalid.');
    }

    let issuer: URL;
    let authorizationEndpoint: URL;
    let redirectUri: URL;

    try {
        issuer = new URL(configuration.issuer);
        authorizationEndpoint = new URL(configuration.authorizationEndpoint);
        redirectUri = new URL(configuration.redirectUri);
    } catch {
        throw new TypeError('Logto authorization URLs must be absolute and valid.');
    }

    if (
        !isAllowedUrl(issuer, configuration.allowInsecureLocalhost) ||
        !isAllowedUrl(authorizationEndpoint, configuration.allowInsecureLocalhost) ||
        !isAllowedUrl(redirectUri, configuration.allowInsecureLocalhost) ||
        issuer.origin !== authorizationEndpoint.origin ||
        authorizationEndpoint.search.length > 0 ||
        authorizationEndpoint.hash.length > 0 ||
        redirectUri.search.length > 0 ||
        redirectUri.hash.length > 0 ||
        configuration.issuer !== issuer.toString().replace(/\/$/, '') ||
        configuration.authorizationEndpoint !== authorizationEndpoint.toString() ||
        configuration.redirectUri !== redirectUri.toString()
    ) {
        throw new TypeError('Logto authorization configuration must use canonical trusted URLs.');
    }

    return authorizationEndpoint;
};

const isAllowedUrl = (url: URL, allowInsecureLocalhost: boolean): boolean => {
    const hasSafeAuthority = url.username.length === 0 && url.password.length === 0;

    return (
        hasSafeAuthority &&
        (url.protocol === 'https:' ||
            (allowInsecureLocalhost && url.protocol === 'http:' && isLoopbackHostname(url.hostname)))
    );
};

const isLoopbackHostname = (hostname: string): boolean => {
    const normalized = hostname.toLowerCase().replace(/^\[|\]$/g, '');

    return normalized === 'localhost' || normalized === '127.0.0.1' || normalized === '::1';
};
