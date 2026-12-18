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

import { z } from 'zod';
import type {
    OidcAuthorizationCodeExchangePort,
    OidcAuthorizationCodeExchangeRequest,
    OidcAuthorizationCodeExchangeResult,
} from '../../../application/ports/OidcAuthorizationCodeExchangePort';
import { OidcProviderUnavailableError } from '../../../application/ports/OidcProviderUnavailableError';

const MAX_AUTHORIZATION_CODE_LENGTH = 8_192;
const MAX_TOKEN_RESPONSE_BYTES = 64 * 1_024;
const REQUEST_TIMEOUT_MS = 5_000;
const CODE_VERIFIER_PATTERN = /^[A-Za-z0-9._~-]{43,128}$/;

const TokenEndpointResponseSchema = z.object({
    id_token: z.string().min(1).max(32_768),
});

export type KeycloakAuthorizationCodeExchangeConfiguration = {
    readonly issuer: string;
    readonly tokenEndpoint: string;
    readonly clientId: string;
    /** Injected from a runtime secret source. Never place this value in tracked configuration. */
    readonly clientSecret: string;
    readonly redirectUri: string;
    /** Explicitly enabled only for isolated loopback development providers. */
    readonly allowInsecureLocalhost: boolean;
};

export class KeycloakAuthorizationCodeExchangeError extends Error {
    constructor() {
        super('The Keycloak authorization code could not be exchanged safely.');
        this.name = 'KeycloakAuthorizationCodeExchangeError';
    }
}

/**
 * Calls only the preconfigured token endpoint with client_secret_basic and PKCE.
 * It rejects redirects, bounds response size/time, and returns only the ID token.
 */
export class KeycloakAuthorizationCodeExchangeAdapter implements OidcAuthorizationCodeExchangePort {
    private readonly tokenEndpoint: URL;
    private readonly authorizationHeader: string;
    private readonly fetcher: typeof fetch;
    private readonly redirectUri: string;

    constructor(
        configuration: KeycloakAuthorizationCodeExchangeConfiguration,
        fetcher: typeof fetch = fetch
    ) {
        this.tokenEndpoint = validateConfiguration(configuration);
        this.redirectUri = configuration.redirectUri;
        this.authorizationHeader = `Basic ${createBasicClientCredentials(configuration.clientId, configuration.clientSecret)}`;
        this.fetcher = fetcher;
    }

    async exchange(request: OidcAuthorizationCodeExchangeRequest): Promise<OidcAuthorizationCodeExchangeResult> {
        if (
            typeof request.code !== 'string' ||
            request.code.length === 0 ||
            request.code.length > MAX_AUTHORIZATION_CODE_LENGTH ||
            !CODE_VERIFIER_PATTERN.test(request.codeVerifier) ||
            request.redirectUri !== this.redirectUri
        ) {
            throw new KeycloakAuthorizationCodeExchangeError();
        }

        let response: Response;

        try {
            response = await this.fetcher(this.tokenEndpoint, {
                method: 'POST',
                headers: {
                    accept: 'application/json',
                    authorization: this.authorizationHeader,
                    'cache-control': 'no-store',
                    'content-type': 'application/x-www-form-urlencoded',
                },
                body: new URLSearchParams({
                    grant_type: 'authorization_code',
                    code: request.code,
                    redirect_uri: this.redirectUri,
                    code_verifier: request.codeVerifier,
                }),
                redirect: 'error',
                signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
            });
        } catch {
            // No answer at all (connection, DNS, TLS, timeout, unexpected redirect): nothing is known about the code.
            throw new OidcProviderUnavailableError();
        }

        if (response.status >= 500) {
            await cancelResponseBody(response);
            throw new OidcProviderUnavailableError();
        }

        if (!response.ok || !isJsonContentType(response.headers.get('content-type'))) {
            await cancelResponseBody(response);
            throw new KeycloakAuthorizationCodeExchangeError();
        }

        let responseText: string;

        try {
            responseText = await readBoundedResponse(response, MAX_TOKEN_RESPONSE_BYTES);
        } catch {
            throw new KeycloakAuthorizationCodeExchangeError();
        }

        let parsedJson: unknown;

        try {
            parsedJson = JSON.parse(responseText);
        } catch {
            throw new KeycloakAuthorizationCodeExchangeError();
        }

        const parsed = TokenEndpointResponseSchema.safeParse(parsedJson);

        if (!parsed.success) {
            throw new KeycloakAuthorizationCodeExchangeError();
        }

        return Object.freeze({ idToken: parsed.data.id_token });
    }
}

const validateConfiguration = (configuration: KeycloakAuthorizationCodeExchangeConfiguration): URL => {
    if (
        configuration.clientId.length === 0 ||
        configuration.clientId !== configuration.clientId.trim() ||
        configuration.clientSecret.length === 0 ||
        typeof configuration.allowInsecureLocalhost !== 'boolean'
    ) {
        throw new Error('Keycloak confidential-client configuration is incomplete.');
    }

    let issuer: URL;
    let tokenEndpoint: URL;
    let redirectUri: URL;

    try {
        issuer = new URL(configuration.issuer);
        tokenEndpoint = new URL(configuration.tokenEndpoint);
        redirectUri = new URL(configuration.redirectUri);
    } catch {
        throw new Error('Keycloak issuer, token endpoint, and callback must be absolute URLs.');
    }

    if (
        !isAllowedUrl(issuer, configuration.allowInsecureLocalhost) ||
        !isAllowedUrl(tokenEndpoint, configuration.allowInsecureLocalhost) ||
        !isAllowedUrl(redirectUri, configuration.allowInsecureLocalhost) ||
        issuer.origin !== tokenEndpoint.origin ||
        issuer.search.length > 0 ||
        issuer.hash.length > 0 ||
        tokenEndpoint.search.length > 0 ||
        tokenEndpoint.hash.length > 0 ||
        redirectUri.search.length > 0 ||
        redirectUri.hash.length > 0 ||
        configuration.issuer !== issuer.toString().replace(/\/$/, '') ||
        configuration.tokenEndpoint !== tokenEndpoint.toString() ||
        configuration.redirectUri !== redirectUri.toString()
    ) {
        throw new Error('Keycloak token endpoint configuration must use canonical trusted URLs.');
    }

    return tokenEndpoint;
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

const createBasicClientCredentials = (clientId: string, clientSecret: string): string => {
    const encodeFormComponent = (value: string): string => new URLSearchParams({ value }).toString().slice('value='.length);

    return Buffer.from(`${encodeFormComponent(clientId)}:${encodeFormComponent(clientSecret)}`, 'utf8').toString('base64');
};

const isJsonContentType = (value: string | null): boolean =>
    value?.split(';', 1)[0]?.trim().toLowerCase() === 'application/json';

const readBoundedResponse = async (response: Response, maxBytes: number): Promise<string> => {
    if (response.body === null) {
        throw new TypeError('Token endpoint response body is empty.');
    }

    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    try {
        while (true) {
            const chunk = await reader.read();

            if (chunk.done) {
                break;
            }

            totalBytes += chunk.value.byteLength;

            if (totalBytes > maxBytes) {
                await reader.cancel();
                throw new RangeError('Token endpoint response exceeds its size limit.');
            }

            chunks.push(chunk.value);
        }
    } finally {
        reader.releaseLock();
    }

    return Buffer.concat(chunks.map(chunk => Buffer.from(chunk))).toString('utf8');
};

const cancelResponseBody = async (response: Response): Promise<void> => {
    try {
        await response.body?.cancel();
    } catch {
        // A rejected or malformed response remains a generic exchange failure.
    }
};
