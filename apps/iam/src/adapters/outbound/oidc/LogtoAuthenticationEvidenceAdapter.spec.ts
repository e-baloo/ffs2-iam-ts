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
import { beforeAll, describe, expect, it } from 'vitest';
import {
    LOGTO_AUTH_TIME_PRECISION_MS,
    LOGTO_WEBAUTHN_MFA_ACR,
    LogtoAuthenticationEvidenceAdapter,
    LogtoAuthenticationEvidenceError,
    type LogtoAuthenticationEvidenceConfiguration,
} from './LogtoAuthenticationEvidenceAdapter';

const ISSUER = 'https://logto.example.test/oidc';
const CLIENT_ID = 'iam-test-client';
const JWKS_URI = 'https://logto.example.test/oidc/jwks';
const EXPECTED_NONCE = 'nonce-value-for-this-transaction';
const SUBJECT = 'opaque-logto-subject';
const AUTH_TIME = 1_796_557_125;
const KEY_ID = 'logto-test-key';

describe('LogtoAuthenticationEvidenceAdapter', () => {
    let adapter: LogtoAuthenticationEvidenceAdapter;
    let sign: (overrides?: Record<string, unknown>, algorithm?: string) => Promise<string>;

    beforeAll(async () => {
        const { privateKey, publicKey } = await generateKeyPair('ES384');
        const publicJwk = await exportJWK(publicKey);
        const keyResolver: JWTVerifyGetKey = createLocalJWKSet({
            keys: [{ ...publicJwk, kid: KEY_ID, alg: 'ES384', use: 'sig' }],
        });
        const configuration: LogtoAuthenticationEvidenceConfiguration = {
            issuer: ISSUER,
            clientId: CLIENT_ID,
            jwksUri: JWKS_URI,
        };

        adapter = new LogtoAuthenticationEvidenceAdapter(configuration, keyResolver);
        sign = async (overrides = {}, algorithm = 'ES384') => {
            const now = Math.floor(Date.now() / 1_000);
            return new SignJWT({
                nonce: EXPECTED_NONCE,
                auth_time: AUTH_TIME,
                acr: LOGTO_WEBAUTHN_MFA_ACR,
                amr: ['pwd', 'pop', 'user', 'mfa'],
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

    it('verifies a Logto ID token and maps only the documented UV WebAuthn evidence', async () => {
        const token = await sign();

        await expect(adapter.verifyAndMapIdToken(token, EXPECTED_NONCE)).resolves.toEqual({
            issuer: ISSUER,
            subject: SUBJECT,
            proof: {
                version: 1,
                method: 'webauthn',
                uv: true,
                authenticated_at_ms: AUTH_TIME * LOGTO_AUTH_TIME_PRECISION_MS,
            },
            timestampPrecisionMs: LOGTO_AUTH_TIME_PRECISION_MS,
        });
    });

    it('accepts a user-verified passkey interaction even when the first factor is also present', async () => {
        const token = await sign({ amr: ['pwd', 'pop', 'user', 'mfa'] });

        await expect(adapter.verifyAndMapIdToken(token, EXPECTED_NONCE)).resolves.toMatchObject({
            proof: { method: 'webauthn', uv: true },
        });
    });

    it.each([
        ['non-WebAuthn MFA', { amr: ['pwd', 'otp', 'mfa'] }],
        ['missing user-verification method marker', { amr: ['pwd', 'pop', 'mfa'] }],
        ['missing MFA marker', { amr: ['pwd', 'pop', 'user'] }],
        ['lower ACR', { acr: 'urn:logto:acr:1fa' }],
        ['missing ACR', { acr: undefined }],
        ['missing AMR', { amr: undefined }],
    ])('rejects %s instead of manufacturing WebAuthn proof', async (_caseName, overrides) => {
        const token = await sign(overrides);

        await expect(adapter.verifyAndMapIdToken(token, EXPECTED_NONCE)).rejects.toBeInstanceOf(
            LogtoAuthenticationEvidenceError
        );
    });

    it('rejects an ID token with a mismatched nonce', async () => {
        const token = await sign();

        await expect(adapter.verifyAndMapIdToken(token, 'another-transaction')).rejects.toBeInstanceOf(
            LogtoAuthenticationEvidenceError
        );
    });

    it('fails closed for malformed runtime inputs', async () => {
        await expect(adapter.verifyAndMapIdToken('', EXPECTED_NONCE)).rejects.toBeInstanceOf(
            LogtoAuthenticationEvidenceError
        );
        await expect(adapter.verifyAndMapIdToken('x'.repeat(32_769), EXPECTED_NONCE)).rejects.toBeInstanceOf(
            LogtoAuthenticationEvidenceError
        );
        await expect(adapter.verifyAndMapIdToken(null as unknown as string, EXPECTED_NONCE)).rejects.toBeInstanceOf(
            LogtoAuthenticationEvidenceError
        );
        await expect(adapter.verifyAndMapIdToken('', null as unknown as string)).rejects.toBeInstanceOf(
            LogtoAuthenticationEvidenceError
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
            LogtoAuthenticationEvidenceError
        );
    });

    it('rejects algorithms outside the qualified ES384 allowlist', async () => {
        const { privateKey, publicKey } = await generateKeyPair('ES256');
        const publicJwk = await exportJWK(publicKey);
        const keyResolver: JWTVerifyGetKey = createLocalJWKSet({
            keys: [{ ...publicJwk, kid: KEY_ID, alg: 'ES256', use: 'sig' }],
        });
        const unapprovedAlgorithmAdapter = new LogtoAuthenticationEvidenceAdapter(
            { issuer: ISSUER, clientId: CLIENT_ID, jwksUri: JWKS_URI },
            keyResolver
        );
        const now = Math.floor(Date.now() / 1_000);
        const token = await new SignJWT({
            nonce: EXPECTED_NONCE,
            auth_time: AUTH_TIME,
            acr: LOGTO_WEBAUTHN_MFA_ACR,
            amr: ['pwd', 'pop', 'user', 'mfa'],
            iss: ISSUER,
            sub: SUBJECT,
            aud: CLIENT_ID,
            exp: now + 300,
            iat: now,
        })
            .setProtectedHeader({ alg: 'ES256', kid: KEY_ID })
            .sign(privateKey);

        await expect(unapprovedAlgorithmAdapter.verifyAndMapIdToken(token, EXPECTED_NONCE)).rejects.toBeInstanceOf(
            LogtoAuthenticationEvidenceError
        );
    });

    it('rejects tampered signatures and does not include token data in errors', async () => {
        const token = await sign();
        const [header, payload, signature] = token.split('.');
        const tampered = `${header}.${payload}.${signature?.replace(/^./, character => (character === 'A' ? 'B' : 'A'))}`;

        await expect(adapter.verifyAndMapIdToken(tampered, EXPECTED_NONCE)).rejects.toMatchObject({
            name: 'LogtoAuthenticationEvidenceError',
            message: expect.not.stringContaining(token),
        });
    });

    it('requires canonical secure issuer and same-origin JWKS configuration', () => {
        expect(
            () =>
                new LogtoAuthenticationEvidenceAdapter({
                    issuer: 'http://logto.example.test/oidc',
                    clientId: CLIENT_ID,
                    jwksUri: JWKS_URI,
                })
        ).toThrow(/secure URLs/);

        expect(
            () =>
                new LogtoAuthenticationEvidenceAdapter({
                    issuer: ISSUER,
                    clientId: CLIENT_ID,
                    jwksUri: 'https://other.example.test/oidc/jwks',
                })
        ).toThrow(/same origin/);
    });

    it('allows HTTP only for an explicitly opted-in loopback provider', () => {
        expect(
            () =>
                new LogtoAuthenticationEvidenceAdapter({
                    issuer: 'http://localhost:19401/oidc',
                    clientId: CLIENT_ID,
                    jwksUri: 'http://localhost:19401/oidc/jwks',
                    allowInsecureLocalhost: true,
                })
        ).not.toThrow();

        expect(
            () =>
                new LogtoAuthenticationEvidenceAdapter({
                    issuer: 'http://logto.example.test/oidc',
                    clientId: CLIENT_ID,
                    jwksUri: 'http://logto.example.test/oidc/jwks',
                    allowInsecureLocalhost: true,
                })
        ).toThrow(/secure URLs/);
    });
});
