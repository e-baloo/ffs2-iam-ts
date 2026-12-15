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

import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from 'jose';
import { z } from 'zod';
import type {
    MachineClientCredentials,
    MachineClientCredentialsAuthenticatorPort,
    VerifiedMachineClientIdentity,
} from '../../../application/ports/MachineClientCredentialsAuthenticatorPort';
import {
    areTrustedCanonicalProviderUrls,
    type KeycloakMachineClientCredentialsConfiguration,
} from '../config/KeycloakMachineClientCredentialsConfiguration';

const MAX_CLIENT_IDENTIFIER_LENGTH = 256;
const MAX_CLIENT_SECRET_LENGTH = 4_096;
const MAX_PROVIDER_ACCESS_TOKEN_LENGTH = 32_768;
const MAX_TOKEN_RESPONSE_BYTES = 64 * 1_024;
const MAX_PROVIDER_TOKEN_AGE_SECONDS = 300;
const REQUEST_TIMEOUT_MS = 5_000;

const TokenEndpointResponseSchema = z.object({
    access_token: z.string().min(1).max(MAX_PROVIDER_ACCESS_TOKEN_LENGTH),
    token_type: z.string().min(1).max(32),
});

const KeycloakMachineAccessTokenClaimsSchema = z.object({
    iss: z.string().url(),
    sub: z.string().min(1).max(512),
    exp: z.number().int().positive().safe(),
    iat: z.number().int().positive().safe(),
    client_id: z.string().min(1).max(MAX_CLIENT_IDENTIFIER_LENGTH),
    azp: z.string().min(1).max(MAX_CLIENT_IDENTIFIER_LENGTH).optional(),
});

export class KeycloakMachineClientCredentialsAuthenticationError extends Error {
    constructor() {
        super('The Keycloak machine client credentials could not be authenticated.');
        this.name = 'KeycloakMachineClientCredentialsAuthenticationError';
    }
}

/**
 * Exchanges client credentials with Keycloak and returns only its verified client identity.
 * The provider access token is an internal authentication artifact, not a resource token:
 * its audience and scopes are not used or returned. This adapter does not issue IAM tokens,
 * resolve IAM bindings, persist credentials, or expose an endpoint.
 */
export class KeycloakMachineClientCredentialsAuthenticatorAdapter implements MachineClientCredentialsAuthenticatorPort {
    private readonly tokenEndpoint: URL;
    private readonly keyResolver: JWTVerifyGetKey;
    private readonly fetcher: typeof fetch;

    constructor(
        private readonly configuration: KeycloakMachineClientCredentialsConfiguration,
        fetcher: typeof fetch = fetch,
        keyResolver?: JWTVerifyGetKey
    ) {
        if (
            typeof configuration.allowInsecureLocalhost !== 'boolean' ||
            !areTrustedCanonicalProviderUrls(
                configuration.issuer,
                configuration.tokenEndpoint,
                configuration.jwksUri,
                configuration.allowInsecureLocalhost
            )
        ) {
            throw new Error('Keycloak machine credential provider URLs must be trusted canonical URLs.');
        }

        this.tokenEndpoint = new URL(configuration.tokenEndpoint);
        this.keyResolver = keyResolver ?? createRemoteJWKSet(new URL(configuration.jwksUri), { timeoutDuration: REQUEST_TIMEOUT_MS });
        this.fetcher = fetcher;
    }

    async authenticate(credentials: MachineClientCredentials): Promise<VerifiedMachineClientIdentity> {
        if (!isValidCredentials(credentials)) {
            throw new KeycloakMachineClientCredentialsAuthenticationError();
        }

        const request = new Request(this.tokenEndpoint, {
            method: 'POST',
            headers: {
                accept: 'application/json',
                authorization: `Basic ${createBasicClientCredentials(credentials.clientIdentifier, credentials.clientSecret)}`,
                'cache-control': 'no-store',
                'content-type': 'application/x-www-form-urlencoded',
            },
            body: new URLSearchParams({ grant_type: 'client_credentials' }),
            redirect: 'error',
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        });

        let response: Response;

        try {
            response = await this.fetcher(request);
        } catch {
            throw new KeycloakMachineClientCredentialsAuthenticationError();
        }

        if (!response.ok || !isJsonContentType(response.headers.get('content-type'))) {
            await cancelResponseBody(response);
            throw new KeycloakMachineClientCredentialsAuthenticationError();
        }

        let responseText: string;

        try {
            responseText = await readBoundedResponse(response, MAX_TOKEN_RESPONSE_BYTES);
        } catch {
            throw new KeycloakMachineClientCredentialsAuthenticationError();
        }

        let parsedJson: unknown;

        try {
            parsedJson = JSON.parse(responseText) as unknown;
        } catch {
            throw new KeycloakMachineClientCredentialsAuthenticationError();
        }

        const tokenResponse = TokenEndpointResponseSchema.safeParse(parsedJson);

        if (!tokenResponse.success || tokenResponse.data.token_type.toLowerCase() !== 'bearer') {
            throw new KeycloakMachineClientCredentialsAuthenticationError();
        }

        try {
            const { payload, protectedHeader } = await jwtVerify(tokenResponse.data.access_token, this.keyResolver, {
                issuer: this.configuration.issuer,
                algorithms: ['RS256'],
                requiredClaims: ['iss', 'sub', 'exp', 'iat', 'client_id'],
                maxTokenAge: MAX_PROVIDER_TOKEN_AGE_SECONDS,
                clockTolerance: 0,
            });

            if (protectedHeader.alg !== 'RS256') {
                throw new KeycloakMachineClientCredentialsAuthenticationError();
            }

            const claims = KeycloakMachineAccessTokenClaimsSchema.safeParse(payload);
            const nowSeconds = Math.floor(Date.now() / 1_000);

            if (
                !claims.success ||
                claims.data.iss !== this.configuration.issuer ||
                claims.data.client_id !== credentials.clientIdentifier ||
                (claims.data.azp !== undefined && claims.data.azp !== credentials.clientIdentifier) ||
                claims.data.exp <= claims.data.iat ||
                claims.data.iat > nowSeconds
            ) {
                throw new KeycloakMachineClientCredentialsAuthenticationError();
            }

            return Object.freeze({
                issuer: claims.data.iss,
                clientIdentifier: claims.data.client_id,
            });
        } catch {
            throw new KeycloakMachineClientCredentialsAuthenticationError();
        }
    }
}

const isValidCredentials = (value: MachineClientCredentials): boolean =>
    value !== null &&
    typeof value === 'object' &&
    typeof value.clientIdentifier === 'string' &&
    value.clientIdentifier.length > 0 &&
    value.clientIdentifier.length <= MAX_CLIENT_IDENTIFIER_LENGTH &&
    value.clientIdentifier === value.clientIdentifier.trim() &&
    !value.clientIdentifier.includes('\0') &&
    typeof value.clientSecret === 'string' &&
    value.clientSecret.length > 0 &&
    value.clientSecret.length <= MAX_CLIENT_SECRET_LENGTH;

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
                throw new RangeError('Provider token response exceeds its size limit.');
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
        // A rejected or malformed provider response remains a generic authentication failure.
    }
};
