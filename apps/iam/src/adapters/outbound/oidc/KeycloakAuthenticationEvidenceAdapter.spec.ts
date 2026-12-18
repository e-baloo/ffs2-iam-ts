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
    errors,
    SignJWT,
    type JWTVerifyGetKey,
} from 'jose';
import { beforeAll, describe, expect, it } from 'vitest';
import { OidcProviderUnavailableError } from '../../../application/ports/OidcProviderUnavailableError';
import {
    KEYCLOAK_AUTH_TIME_PRECISION_MS,
    KEYCLOAK_WEBAUTHN_UV_AMR,
    KeycloakAuthenticationEvidenceAdapter,
    KeycloakAuthenticationEvidenceError,
    type KeycloakAuthenticationEvidenceConfiguration,
} from './KeycloakAuthenticationEvidenceAdapter';

const ISSUER = 'https://keycloak.example.test/realms/ffs2';
const CLIENT_ID = 'iam-test-client';
const JWKS_URI = 'https://keycloak.example.test/realms/ffs2/protocol/openid-connect/certs';
const EXPECTED_NONCE = 'nonce-value-for-this-transaction';
const SUBJECT = 'opaque-keycloak-subject';
const AUTH_TIME = 1_796_557_125;
const KEY_ID = 'keycloak-test-key';

describe('KeycloakAuthenticationEvidenceAdapter', () => {
    let adapter: KeycloakAuthenticationEvidenceAdapter;
    let sign: (overrides?: Record<string, unknown>, algorithm?: string) => Promise<string>;

    beforeAll(async () => {
        const { privateKey, publicKey } = await generateKeyPair('RS256');
        const publicJwk = await exportJWK(publicKey);
        const keyResolver: JWTVerifyGetKey = createLocalJWKSet({
            keys: [{ ...publicJwk, kid: KEY_ID, alg: 'RS256', use: 'sig' }],
        });
        const configuration: KeycloakAuthenticationEvidenceConfiguration = {
            issuer: ISSUER,
            clientId: CLIENT_ID,
            jwksUri: JWKS_URI,
        };

        adapter = new KeycloakAuthenticationEvidenceAdapter(configuration, keyResolver);
        sign = async (overrides = {}, algorithm = 'RS256') => {
            const now = Math.floor(Date.now() / 1_000);
            return new SignJWT({
                nonce: EXPECTED_NONCE,
                auth_time: AUTH_TIME,
                amr: ['pwd', KEYCLOAK_WEBAUTHN_UV_AMR],
                iss: ISSUER,
                sub: SUBJECT,
                aud: CLIENT_ID,
                exp: now + 300,
                iat: now,
                ...overrides,
            })
                .setProtectedHeader({ alg: algorithm, kid: KEY_ID })
                .sign(privateKey);
        };
    });

    it('verifies a Keycloak ID token and maps its configured WebAuthn AMR marker', async () => {
        const token = await sign();

        await expect(adapter.verifyAndMapIdToken(token, EXPECTED_NONCE)).resolves.toEqual({
            issuer: ISSUER,
            subject: SUBJECT,
            proof: {
                version: 1,
                method: 'webauthn',
                uv: true,
                authenticated_at_ms: AUTH_TIME * KEYCLOAK_AUTH_TIME_PRECISION_MS,
            },
            timestampPrecisionMs: KEYCLOAK_AUTH_TIME_PRECISION_MS,
        });
    });

    it('accepts the configured WebAuthn marker when the flow also records password', async () => {
        const token = await sign({ amr: ['pwd', KEYCLOAK_WEBAUTHN_UV_AMR] });

        await expect(adapter.verifyAndMapIdToken(token, EXPECTED_NONCE)).resolves.toMatchObject({
            proof: { method: 'webauthn', uv: true },
        });
    });

    it.each([
        ['non-WebAuthn MFA', { amr: ['pwd', 'otp', 'mfa'] }],
        ['password only', { amr: ['pwd'] }],
        ['unrelated WebAuthn marker', { amr: ['pwd', 'hwk'] }],
        ['missing AMR', { amr: undefined }],
    ])('rejects %s instead of manufacturing WebAuthn proof', async (_caseName, overrides) => {
        const token = await sign(overrides);

        await expect(adapter.verifyAndMapIdToken(token, EXPECTED_NONCE)).rejects.toBeInstanceOf(
            KeycloakAuthenticationEvidenceError
        );
    });

    it('rejects an ID token with a mismatched nonce', async () => {
        const token = await sign();

        await expect(adapter.verifyAndMapIdToken(token, 'another-transaction')).rejects.toBeInstanceOf(
            KeycloakAuthenticationEvidenceError
        );
    });

    it('fails closed for malformed runtime inputs', async () => {
        await expect(adapter.verifyAndMapIdToken('', EXPECTED_NONCE)).rejects.toBeInstanceOf(
            KeycloakAuthenticationEvidenceError
        );
        await expect(adapter.verifyAndMapIdToken('x'.repeat(32_769), EXPECTED_NONCE)).rejects.toBeInstanceOf(
            KeycloakAuthenticationEvidenceError
        );
        await expect(adapter.verifyAndMapIdToken(null as unknown as string, EXPECTED_NONCE)).rejects.toBeInstanceOf(
            KeycloakAuthenticationEvidenceError
        );
        await expect(adapter.verifyAndMapIdToken('', null as unknown as string)).rejects.toBeInstanceOf(
            KeycloakAuthenticationEvidenceError
        );
    });

    it.each([
        ['wrong issuer', { iss: 'https://attacker.example.test/oidc' }],
        ['wrong audience', { aud: 'another-client' }],
        ['wrong authorized party', { aud: [CLIENT_ID, 'another-client'], azp: 'another-client' }],
        ['missing authentication time', { auth_time: undefined }],
        ['non-integer authentication time', { auth_time: AUTH_TIME + 0.5 }],
        ['authentication time after token issue', { auth_time: Math.floor(Date.now() / 1_000) + 60 }],
        ['expiration before issue time', { exp: Math.floor(Date.now() / 1_000) - 60 }],
        ['expired token', { exp: Math.floor(Date.now() / 1_000) - 1 }],
        ['stale token issue time', { iat: Math.floor(Date.now() / 1_000) - 3_601 }],
    ])('rejects %s', async (_caseName, overrides) => {
        const token = await sign(overrides);

        await expect(adapter.verifyAndMapIdToken(token, EXPECTED_NONCE)).rejects.toBeInstanceOf(
            KeycloakAuthenticationEvidenceError
        );
    });

    it('rejects algorithms outside the pinned RS256 allowlist', async () => {
        const { privateKey, publicKey } = await generateKeyPair('ES256');
        const publicJwk = await exportJWK(publicKey);
        const keyResolver: JWTVerifyGetKey = createLocalJWKSet({
            keys: [{ ...publicJwk, kid: KEY_ID, alg: 'ES256', use: 'sig' }],
        });
        const unapprovedAlgorithmAdapter = new KeycloakAuthenticationEvidenceAdapter(
            { issuer: ISSUER, clientId: CLIENT_ID, jwksUri: JWKS_URI },
            keyResolver
        );
        const now = Math.floor(Date.now() / 1_000);
        const token = await new SignJWT({
            nonce: EXPECTED_NONCE,
            auth_time: AUTH_TIME,
            amr: ['pwd', KEYCLOAK_WEBAUTHN_UV_AMR],
            iss: ISSUER,
            sub: SUBJECT,
            aud: CLIENT_ID,
            exp: now + 300,
            iat: now,
        })
            .setProtectedHeader({ alg: 'ES256', kid: KEY_ID })
            .sign(privateKey);

        await expect(unapprovedAlgorithmAdapter.verifyAndMapIdToken(token, EXPECTED_NONCE)).rejects.toBeInstanceOf(
            KeycloakAuthenticationEvidenceError
        );
    });

    it('rejects tampered signatures and does not include token data in errors', async () => {
        const token = await sign();
        const [header, payload, signature] = token.split('.');
        const tampered = `${header}.${payload}.${signature?.replace(/^./, character => (character === 'A' ? 'B' : 'A'))}`;

        await expect(adapter.verifyAndMapIdToken(tampered, EXPECTED_NONCE)).rejects.toMatchObject({
            name: 'KeycloakAuthenticationEvidenceError',
            message: expect.not.stringContaining(token),
        });
    });

    it('reports an unretrievable key set as a provider outage and an unmatched key as a rejected token', async () => {
        const token = await sign();
        const configuration: KeycloakAuthenticationEvidenceConfiguration = {
            issuer: ISSUER,
            clientId: CLIENT_ID,
            jwksUri: JWKS_URI,
        };
        const failingWith = (error: unknown): KeycloakAuthenticationEvidenceAdapter =>
            new KeycloakAuthenticationEvidenceAdapter(configuration, async () => {
                throw error;
            });
        const unavailable = [
            new TypeError('fetch failed'),
            new errors.JWKSTimeout(),
            new errors.JOSEError('Expected 200 OK from the JSON Web Key Set HTTP response'),
            new errors.JWKSInvalid('JSON Web Key Set malformed'),
        ];

        for (const error of unavailable) {
            await expect(failingWith(error).verifyAndMapIdToken(token, EXPECTED_NONCE)).rejects.toBeInstanceOf(
                OidcProviderUnavailableError
            );
        }

        for (const error of [new errors.JWKSNoMatchingKey(), new errors.JWKSMultipleMatchingKeys()]) {
            await expect(failingWith(error).verifyAndMapIdToken(token, EXPECTED_NONCE)).rejects.toBeInstanceOf(
                KeycloakAuthenticationEvidenceError
            );
        }
    });

    it('requires canonical secure issuer and same-origin JWKS configuration', () => {
        expect(
            () =>
                new KeycloakAuthenticationEvidenceAdapter({
                    issuer: 'http://keycloak.example.test/oidc',
                    clientId: CLIENT_ID,
                    jwksUri: JWKS_URI,
                })
        ).toThrow(/secure URLs/);

        expect(
            () =>
                new KeycloakAuthenticationEvidenceAdapter({
                    issuer: ISSUER,
                    clientId: CLIENT_ID,
                    jwksUri: 'https://other.example.test/oidc/jwks',
                })
        ).toThrow(/same origin/);
    });

    it('allows HTTP only for an explicitly opted-in loopback provider', () => {
        expect(
            () =>
                new KeycloakAuthenticationEvidenceAdapter({
                    issuer: 'http://localhost:19401/oidc',
                    clientId: CLIENT_ID,
                    jwksUri: 'http://localhost:19401/oidc/jwks',
                    allowInsecureLocalhost: true,
                })
        ).not.toThrow();

        expect(
            () =>
                new KeycloakAuthenticationEvidenceAdapter({
                    issuer: 'http://keycloak.example.test/oidc',
                    clientId: CLIENT_ID,
                    jwksUri: 'http://keycloak.example.test/oidc/jwks',
                    allowInsecureLocalhost: true,
                })
        ).toThrow(/secure URLs/);
    });
});
