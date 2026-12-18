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

import { describe, expect, it, vi } from 'vitest';
import {
    KeycloakAuthorizationCodeExchangeAdapter,
    KeycloakAuthorizationCodeExchangeError,
    type KeycloakAuthorizationCodeExchangeConfiguration,
} from './KeycloakAuthorizationCodeExchangeAdapter';

const configuration: KeycloakAuthorizationCodeExchangeConfiguration = Object.freeze({
    issuer: 'http://localhost:19401/oidc',
    tokenEndpoint: 'http://localhost:19401/oidc/token',
    clientId: 'iam-local:confidential-client',
    clientSecret: 'runtime-only secret/value',
    redirectUri: 'https://localhost:8443/auth/oidc/callback',
    allowInsecureLocalhost: true,
});

const request = Object.freeze({
    code: 'one-time-authorization-code',
    codeVerifier: '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz',
    redirectUri: configuration.redirectUri,
});

describe('KeycloakAuthorizationCodeExchangeAdapter', () => {
    it('uses client_secret_basic and PKCE, returning only the ID token', async () => {
        const fetcher = vi.fn<typeof fetch>(async () =>
            Response.json({
                id_token: 'signed-provider-id-token',
                access_token: 'discarded-access-token',
                refresh_token: 'discarded-refresh-token',
                token_type: 'Bearer',
                expires_in: 300,
            })
        );
        const adapter = new KeycloakAuthorizationCodeExchangeAdapter(configuration, fetcher);

        await expect(adapter.exchange(request)).resolves.toEqual({ idToken: 'signed-provider-id-token' });
        expect(fetcher).toHaveBeenCalledOnce();

        const [endpoint, init] = fetcher.mock.calls[0] ?? [];
        expect(String(endpoint)).toBe(configuration.tokenEndpoint);
        expect(init?.method).toBe('POST');
        expect(init?.redirect).toBe('error');
        expect(init?.headers).toMatchObject({
            accept: 'application/json',
            'cache-control': 'no-store',
            'content-type': 'application/x-www-form-urlencoded',
        });

        const expectedEncode = (value: string): string =>
            new URLSearchParams({ value }).toString().slice('value='.length);
        expect((init?.headers as Record<string, string>).authorization).toBe(
            `Basic ${Buffer.from(
                `${expectedEncode(configuration.clientId)}:${expectedEncode(configuration.clientSecret)}`,
                'utf8'
            ).toString('base64')}`
        );

        const body = new URLSearchParams(String(init?.body));
        expect(Object.fromEntries(body)).toEqual({
            grant_type: 'authorization_code',
            code: request.code,
            redirect_uri: request.redirectUri,
            code_verifier: request.codeVerifier,
        });
        expect(String(init?.body)).not.toContain(configuration.clientSecret);
    });

    it('rejects a redirect mismatch before any network request', async () => {
        const fetcher = vi.fn<typeof fetch>();
        const adapter = new KeycloakAuthorizationCodeExchangeAdapter(configuration, fetcher);

        await expect(adapter.exchange({ ...request, redirectUri: 'https://localhost/attacker' })).rejects.toBeInstanceOf(
            KeycloakAuthorizationCodeExchangeError
        );
        expect(fetcher).not.toHaveBeenCalled();
    });

    it('reports an unreachable provider, a timeout or a 5xx answer as unavailable, not as a rejected code', async () => {
        const failures: Array<typeof fetch> = [
            vi.fn<typeof fetch>(async () => {
                throw new TypeError('fetch failed');
            }),
            vi.fn<typeof fetch>(async () => {
                throw new DOMException('The operation timed out.', 'TimeoutError');
            }),
            vi.fn<typeof fetch>(async () => new Response('upstream detail', { status: 500 })),
            vi.fn<typeof fetch>(async () => new Response('upstream detail', { status: 503 })),
        ];

        for (const fetcher of failures) {
            const adapter = new KeycloakAuthorizationCodeExchangeAdapter(configuration, fetcher);

            await expect(adapter.exchange(request)).rejects.toMatchObject({
                name: 'OidcProviderUnavailableError',
                message: expect.not.stringContaining('upstream'),
            });
        }
    });

    it('keeps a client-error answer from the provider a rejected code', async () => {
        for (const status of [400, 401, 429]) {
            const adapter = new KeycloakAuthorizationCodeExchangeAdapter(
                configuration,
                vi.fn<typeof fetch>(async () => new Response('{"error":"invalid_grant"}', { status }))
            );

            await expect(adapter.exchange(request)).rejects.toMatchObject({
                name: 'KeycloakAuthorizationCodeExchangeError',
            });
        }
    });

    it('fails with a generic error for non-success, non-JSON, malformed and oversized responses', async () => {
        const cases = [
            new Response('provider error with sensitive details', { status: 400 }),
            new Response('not json', { headers: { 'content-type': 'text/plain' } }),
            Response.json({ access_token: 'token-without-an-id-token' }),
            new Response(JSON.stringify({ id_token: 'x'.repeat(65 * 1_024) }), {
                headers: { 'content-type': 'application/json' },
            }),
        ];

        for (const response of cases) {
            const adapter = new KeycloakAuthorizationCodeExchangeAdapter(
                configuration,
                vi.fn<typeof fetch>(async () => response)
            );

            await expect(adapter.exchange(request)).rejects.toMatchObject({
                name: 'KeycloakAuthorizationCodeExchangeError',
                message: expect.not.stringContaining(request.code),
            });
        }
    });

    it('rejects untrusted endpoints and insecure non-loopback configuration', () => {
        expect(
            () =>
                new KeycloakAuthorizationCodeExchangeAdapter({
                    ...configuration,
                    tokenEndpoint: 'http://untrusted.example.test/oidc/token',
                })
        ).toThrow(/canonical trusted URLs/);

        expect(
            () =>
                new KeycloakAuthorizationCodeExchangeAdapter({
                    ...configuration,
                    issuer: 'http://keycloak.example.test/oidc',
                    tokenEndpoint: 'http://keycloak.example.test/oidc/token',
                })
        ).toThrow(/canonical trusted URLs/);
    });
});
