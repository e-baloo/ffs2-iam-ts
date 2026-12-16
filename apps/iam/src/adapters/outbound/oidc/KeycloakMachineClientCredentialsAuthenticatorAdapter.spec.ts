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

import {
    createLocalJWKSet,
    exportJWK,
    generateKeyPair,
    SignJWT,
    type JWTVerifyGetKey,
} from 'jose';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import {
    KeycloakMachineClientCredentialsAuthenticationError,
    KeycloakMachineClientCredentialsAuthenticatorAdapter,
} from './KeycloakMachineClientCredentialsAuthenticatorAdapter';
import type { KeycloakMachineClientCredentialsConfiguration } from '../config/KeycloakMachineClientCredentialsConfiguration';

const ISSUER = 'https://keycloak.example.test/realms/machine-test';
const TOKEN_ENDPOINT = `${ISSUER}/protocol/openid-connect/token`;
const JWKS_URI = `${ISSUER}/protocol/openid-connect/certs`;
const CLIENT_ID = 'ffs2-iam-machine-qualification';
const CLIENT_SECRET = 'runtime only:/secret';
const KEY_ID = 'machine-provider-key';

const configuration: KeycloakMachineClientCredentialsConfiguration = Object.freeze({
    issuer: ISSUER,
    tokenEndpoint: TOKEN_ENDPOINT,
    jwksUri: JWKS_URI,
    allowInsecureLocalhost: false,
});

describe('KeycloakMachineClientCredentialsAuthenticatorAdapter', () => {
    let sign: (overrides?: Record<string, unknown>, algorithm?: string) => Promise<string>;

    beforeAll(async () => {
        const { privateKey, publicKey } = await generateKeyPair('RS256');
        const publicJwk = await exportJWK(publicKey);
        const keyResolver: JWTVerifyGetKey = createLocalJWKSet({
            keys: [{ ...publicJwk, kid: KEY_ID, alg: 'RS256', use: 'sig' }],
        });
        sharedKeyResolver = keyResolver;
        sign = async (overrides = {}, algorithm = 'RS256') => {
            const now = Math.floor(Date.now() / 1_000);

            return new SignJWT({
                iss: ISSUER,
                sub: 'service-account-subject-not-used-as-client-identity',
                client_id: CLIENT_ID,
                azp: CLIENT_ID,
                exp: now + 300,
                iat: now,
                scope: '',
                ...overrides,
            })
                .setProtectedHeader({ alg: algorithm, kid: KEY_ID, typ: 'JWT' })
                .sign(privateKey);
        };
    });

    it('authenticates with client_secret_basic and returns only the signed client identity', async () => {
        const accessToken = await sign();
        const fetcher = vi.fn<typeof fetch>(async () =>
            Response.json({
                access_token: accessToken,
                token_type: 'Bearer',
                expires_in: 300,
                refresh_token: 'provider-refresh-token-must-not-escape',
            })
        );
        const subject = new KeycloakMachineClientCredentialsAuthenticatorAdapter(configuration, fetcher, adapterKeyResolver());

        await expect(subject.authenticate({ clientIdentifier: CLIENT_ID, clientSecret: CLIENT_SECRET })).resolves.toEqual({
            issuer: ISSUER,
            clientIdentifier: CLIENT_ID,
        });

        expect(fetcher).toHaveBeenCalledOnce();
        const requestInput = fetcher.mock.calls[0]?.[0];

        if (!(requestInput instanceof Request)) {
            throw new Error('Expected the adapter to pass a preconfigured Request.');
        }

        expect(requestInput.url).toBe(TOKEN_ENDPOINT);
        expect(requestInput.method).toBe('POST');
        expect(requestInput.redirect).toBe('error');
        expect(requestInput.headers.get('accept')).toBe('application/json');
        expect(requestInput.headers.get('cache-control')).toBe('no-store');
        expect(requestInput.headers.get('content-type')).toBe('application/x-www-form-urlencoded');

        const encodeFormComponent = (value: string): string => new URLSearchParams({ value }).toString().slice('value='.length);
        expect(requestInput.headers.get('authorization')).toBe(
            `Basic ${Buffer.from(`${encodeFormComponent(CLIENT_ID)}:${encodeFormComponent(CLIENT_SECRET)}`).toString('base64')}`
        );

        const body = new URLSearchParams(await requestInput.clone().text());
        expect(Object.fromEntries(body)).toEqual({ grant_type: 'client_credentials' });
        expect(body.toString()).not.toContain(CLIENT_SECRET);
    });

    it('accepts the qualified no-audience provider token profile without using provider scopes', async () => {
        const accessToken = await sign();
        const fetcher = vi.fn<typeof fetch>(async () => Response.json({ access_token: accessToken, token_type: 'bearer' }));
        const subject = new KeycloakMachineClientCredentialsAuthenticatorAdapter(configuration, fetcher, adapterKeyResolver());

        await expect(subject.authenticate({ clientIdentifier: CLIENT_ID, clientSecret: CLIENT_SECRET })).resolves.toEqual({
            issuer: ISSUER,
            clientIdentifier: CLIENT_ID,
        });
    });

    it.each([
        ['mismatched signed client_id', { client_id: 'another-client' }],
        ['mismatched authorized party', { azp: 'another-client' }],
        ['missing signed client_id', { client_id: undefined }],
        ['wrong issuer', { iss: 'https://other.example.test/realms/machine-test' }],
        ['missing subject', { sub: undefined }],
        ['expired token', { exp: Math.floor(Date.now() / 1_000) - 1 }],
        ['future issue time', { iat: Math.floor(Date.now() / 1_000) + 60 }],
        ['expiration before issue time', { exp: Math.floor(Date.now() / 1_000) + 1, iat: Math.floor(Date.now() / 1_000) + 2 }],
        ['stale provider token', { iat: Math.floor(Date.now() / 1_000) - 301 }],
    ])('rejects %s with a generic error', async (_caseName, overrides) => {
        const accessToken = await sign(overrides);
        const fetcher = vi.fn<typeof fetch>(async () => Response.json({ access_token: accessToken, token_type: 'Bearer' }));
        const subject = new KeycloakMachineClientCredentialsAuthenticatorAdapter(configuration, fetcher, adapterKeyResolver());

        await expect(subject.authenticate({ clientIdentifier: CLIENT_ID, clientSecret: CLIENT_SECRET })).rejects.toMatchObject({
            name: 'KeycloakMachineClientCredentialsAuthenticationError',
            message: expect.not.stringContaining(CLIENT_SECRET),
        });
    });

    it('rejects algorithms outside the pinned RS256 allowlist', async () => {
        const { privateKey } = await generateKeyPair('RS384');
        const now = Math.floor(Date.now() / 1_000);
        const accessToken = await new SignJWT({
            iss: ISSUER,
            sub: 'service-account-subject',
            client_id: CLIENT_ID,
            azp: CLIENT_ID,
            exp: now + 300,
            iat: now,
        })
            .setProtectedHeader({ alg: 'RS384', kid: KEY_ID, typ: 'JWT' })
            .sign(privateKey);
        const fetcher = vi.fn<typeof fetch>(async () => Response.json({ access_token: accessToken, token_type: 'Bearer' }));
        const subject = new KeycloakMachineClientCredentialsAuthenticatorAdapter(configuration, fetcher, adapterKeyResolver());

        await expect(subject.authenticate({ clientIdentifier: CLIENT_ID, clientSecret: CLIENT_SECRET })).rejects.toBeInstanceOf(
            KeycloakMachineClientCredentialsAuthenticationError
        );
    });

    it('rejects malformed credentials before making a provider request', async () => {
        const fetcher = vi.fn<typeof fetch>();
        const subject = new KeycloakMachineClientCredentialsAuthenticatorAdapter(configuration, fetcher, adapterKeyResolver());

        for (const credentials of [
            { clientIdentifier: '', clientSecret: CLIENT_SECRET },
            { clientIdentifier: ' padded ', clientSecret: CLIENT_SECRET },
            { clientIdentifier: CLIENT_ID, clientSecret: '' },
            { clientIdentifier: CLIENT_ID, clientSecret: 'x'.repeat(4_097) },
        ]) {
            await expect(subject.authenticate(credentials)).rejects.toBeInstanceOf(
                KeycloakMachineClientCredentialsAuthenticationError
            );
        }

        expect(fetcher).not.toHaveBeenCalled();
    });

    it('hides provider errors, malformed responses, and oversized payload details', async () => {
        const responses = [
            new Response('provider detail with secret text', { status: 401 }),
            new Response('not json', { headers: { 'content-type': 'text/plain' } }),
            Response.json({ access_token: 'not-a-token', token_type: 'Bearer' }),
            new Response(JSON.stringify({ access_token: 'x'.repeat(70 * 1_024), token_type: 'Bearer' }), {
                headers: { 'content-type': 'application/json' },
            }),
        ];

        for (const response of responses) {
            const fetcher = vi.fn<typeof fetch>(async () => response);
            const subject = new KeycloakMachineClientCredentialsAuthenticatorAdapter(configuration, fetcher, adapterKeyResolver());

            await expect(subject.authenticate({ clientIdentifier: CLIENT_ID, clientSecret: CLIENT_SECRET })).rejects.toMatchObject({
                name: 'KeycloakMachineClientCredentialsAuthenticationError',
                message: expect.not.stringContaining('provider detail'),
            });
        }
    });

    it('classifies invalid upstream credentials separately from temporary provider failures without details', async () => {
        const invalidCredentials = new KeycloakMachineClientCredentialsAuthenticatorAdapter(
            configuration,
            vi.fn<typeof fetch>(async () => new Response('private provider response', { status: 401 })),
            adapterKeyResolver()
        );
        const unavailable = new KeycloakMachineClientCredentialsAuthenticatorAdapter(
            configuration,
            vi.fn<typeof fetch>(async () => new Response('private provider response', { status: 503 })),
            adapterKeyResolver()
        );

        await expect(invalidCredentials.authenticate({ clientIdentifier: CLIENT_ID, clientSecret: CLIENT_SECRET })).rejects.toMatchObject({
            name: 'KeycloakMachineClientCredentialsAuthenticationError',
            reason: 'invalid-credentials',
            message: expect.not.stringContaining('private provider response'),
        });
        await expect(unavailable.authenticate({ clientIdentifier: CLIENT_ID, clientSecret: CLIENT_SECRET })).rejects.toMatchObject({
            name: 'KeycloakMachineClientCredentialsAuthenticationError',
            reason: 'provider-unavailable',
            message: expect.not.stringContaining('private provider response'),
        });
    });

    it('rejects untrusted provider configuration', () => {
        expect(
            () =>
                new KeycloakMachineClientCredentialsAuthenticatorAdapter({
                    ...configuration,
                    tokenEndpoint: 'http://untrusted.example.test/token',
                })
        ).toThrow(/trusted canonical URLs/);
    });
});

const adapterKeyResolver = (): JWTVerifyGetKey => {
    // The test adapter created in beforeAll uses the same deterministic in-memory test JWKS.
    // Its resolver is recovered from the module-scoped test fixture below.
    if (sharedKeyResolver === undefined) {
        throw new Error('Test JWKS has not been initialized.');
    }

    return sharedKeyResolver;
};

let sharedKeyResolver: JWTVerifyGetKey | undefined;
