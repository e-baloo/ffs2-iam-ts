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

import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { SignJWT } from 'jose';
import { describe, expect, it } from 'vitest';
import { parseUnixTimestampSeconds } from '../../../domain/durations';
import { parseCustomerId } from '../../../domain/identifiers';
import { parseUuidV7 } from '../../../types/UuidV7';
import { JoseCustomerAccessTokenVerifierAdapter } from './JoseCustomerAccessTokenVerifierAdapter';

const ISSUER = 'https://iam.example.test';
const AUDIENCE = 'core-api';
const KEY_ID = 'iam-rs256-v1';
const USER_ID = 'user-synthetic-1';
const SESSION_ID = '018f47a2-7b3c-7def-8abc-1234567890ad';
const CUSTOMER_ID = '1000000001';

describe('JoseCustomerAccessTokenVerifierAdapter', () => {
    it('verifies the exact IAM claim/header contract against a trusted key id', async () => {
        const keyPair = generateKeyPairSync('rsa', { modulusLength: 2_048 });
        const retiringKeyPair = generateKeyPairSync('rsa', { modulusLength: 2_048 });
        const verifier = createVerifier([
            { keyId: KEY_ID, publicKey: keyPair.publicKey },
            { keyId: 'iam-rs256-v0', publicKey: retiringKeyPair.publicKey },
        ]);
        const token = await createToken(keyPair.privateKey);

        await expect(
            verifier.verifyCustomerAccessToken(token, parseUnixTimestampSeconds(1_000))
        ).resolves.toEqual({
            userId: USER_ID,
            sessionId: parseUuidV7(SESSION_ID),
            customerId: parseCustomerId(CUSTOMER_ID),
            userSecurityEpoch: 7,
            issuedAtSeconds: parseUnixTimestampSeconds(1_000),
            notBeforeSeconds: parseUnixTimestampSeconds(1_000),
            expiresAtSeconds: parseUnixTimestampSeconds(1_300),
        });
    });

    it('continues to verify tokens signed by a configured retiring key during a rotation overlap', async () => {
        const currentKeyPair = generateKeyPairSync('rsa', { modulusLength: 2_048 });
        const retiringKeyPair = generateKeyPairSync('rsa', { modulusLength: 2_048 });
        const verifier = createVerifier([
            { keyId: KEY_ID, publicKey: currentKeyPair.publicKey },
            { keyId: 'iam-rs256-v0', publicKey: retiringKeyPair.publicKey },
        ]);
        const token = await createToken(retiringKeyPair.privateKey, { keyId: 'iam-rs256-v0' });

        await expect(
            verifier.verifyCustomerAccessToken(token, parseUnixTimestampSeconds(1_000))
        ).resolves.toMatchObject({ userId: USER_ID, customerId: parseCustomerId(CUSTOMER_ID) });
    });

    it.each([
        { name: 'unknown key id', options: { keyId: 'untrusted-key' } },
        { name: 'unexpected protected-header field', options: { extraHeader: { jku: 'https://attacker.example/jwks' } } },
        { name: 'wrong token type', options: { extraHeader: { typ: 'at+jwt' } } },
        { name: 'unexpected payload claim', options: { extraPayload: { role: 'admin' } } },
        { name: 'wrong audience', options: { audience: 'other-api' } },
        { name: 'audience array containing the trusted audience', options: { audience: [AUDIENCE, 'other-api'] } },
        { name: 'future not-before time', options: { notBeforeSeconds: 1_001 } },
        { name: 'more than one hour lifetime', options: { expiresAtSeconds: 4_601 } },
        { name: 'invalid session identifier', options: { extraPayload: { sid: 'not-a-uuidv7' } } },
        { name: 'invalid customer identifier', options: { extraPayload: { cid: 'invalid' } } },
        { name: 'negative security epoch', options: { extraPayload: { epoch: -1 } } },
    ])('fails closed for $name', async ({ options }) => {
        const keyPair = generateKeyPairSync('rsa', { modulusLength: 2_048 });
        const verifier = createVerifier([{ keyId: KEY_ID, publicKey: keyPair.publicKey }]);
        const token = await createToken(keyPair.privateKey, options);

        await expect(
            verifier.verifyCustomerAccessToken(token, parseUnixTimestampSeconds(1_000))
        ).resolves.toBeUndefined();
    });

    it('rejects invalid signatures, expired tokens, and tokens without the RS256 contract', async () => {
        const trustedKeyPair = generateKeyPairSync('rsa', { modulusLength: 2_048 });
        const untrustedKeyPair = generateKeyPairSync('rsa', { modulusLength: 2_048 });
        const verifier = createVerifier([{ keyId: KEY_ID, publicKey: trustedKeyPair.publicKey }]);
        const wrongSignature = await createToken(untrustedKeyPair.privateKey);
        const valid = await createToken(trustedKeyPair.privateKey);
        const expired = await createToken(trustedKeyPair.privateKey, { expiresAtSeconds: 1_000 });
        const hmacToken = await createHmacToken();

        await expect(
            verifier.verifyCustomerAccessToken(wrongSignature, parseUnixTimestampSeconds(1_000))
        ).resolves.toBeUndefined();
        await expect(
            verifier.verifyCustomerAccessToken(expired, parseUnixTimestampSeconds(1_000))
        ).resolves.toBeUndefined();
        await expect(
            verifier.verifyCustomerAccessToken(hmacToken, parseUnixTimestampSeconds(1_000))
        ).resolves.toBeUndefined();
        await expect(
            verifier.verifyCustomerAccessToken(valid, parseUnixTimestampSeconds(1_300))
        ).resolves.toBeUndefined();
        await expect(
            verifier.verifyCustomerAccessToken(valid, parseUnixTimestampSeconds(-1))
        ).resolves.toBeUndefined();
    });

    it('rejects weak, wrong-type, duplicate, or absent trusted verification keys at construction', () => {
        const rsa = generateKeyPairSync('rsa', { modulusLength: 2_048 });
        const weakRsa = generateKeyPairSync('rsa', { modulusLength: 1_024 });
        const ed25519 = generateKeyPairSync('ed25519');

        expect(() => createVerifier([])).toThrow('IAM access-token verification configuration is invalid.');
        expect(() => createVerifier([{ keyId: KEY_ID, publicKey: rsa.privateKey }])).toThrow(
            'IAM access-token verification configuration is invalid.'
        );
        expect(() => createVerifier([{ keyId: KEY_ID, publicKey: weakRsa.publicKey }])).toThrow(
            'IAM access-token verification configuration is invalid.'
        );
        expect(() => createVerifier([{ keyId: KEY_ID, publicKey: ed25519.publicKey }])).toThrow(
            'IAM access-token verification configuration is invalid.'
        );
        expect(() =>
            createVerifier([
                { keyId: KEY_ID, publicKey: rsa.publicKey },
                { keyId: KEY_ID, publicKey: rsa.publicKey },
            ])
        ).toThrow('IAM access-token verification configuration is invalid.');
    });
});

interface TokenOverrides {
    readonly keyId?: string;
    readonly audience?: string | string[];
    readonly issuedAtSeconds?: number;
    readonly notBeforeSeconds?: number;
    readonly expiresAtSeconds?: number;
    readonly extraHeader?: Readonly<Record<string, unknown>>;
    readonly extraPayload?: Readonly<Record<string, unknown>>;
}

const createVerifier = (verificationKeys: readonly { readonly keyId: string; readonly publicKey: KeyObject }[]) =>
    new JoseCustomerAccessTokenVerifierAdapter({ issuer: ISSUER, audience: AUDIENCE, verificationKeys });

const createToken = async (privateKey: KeyObject, overrides: TokenOverrides = {}): Promise<string> => {
    const issuedAtSeconds = overrides.issuedAtSeconds ?? 1_000;
    const notBeforeSeconds = overrides.notBeforeSeconds ?? issuedAtSeconds;
    const expiresAtSeconds = overrides.expiresAtSeconds ?? 1_300;

    return new SignJWT({
        sid: SESSION_ID,
        cid: CUSTOMER_ID,
        epoch: 7,
        ...overrides.extraPayload,
    })
        .setProtectedHeader({
            alg: 'RS256',
            kid: overrides.keyId ?? KEY_ID,
            typ: 'JWT',
            ...overrides.extraHeader,
        })
        .setIssuer(ISSUER)
        .setAudience(overrides.audience ?? AUDIENCE)
        .setSubject(USER_ID)
        .setIssuedAt(issuedAtSeconds)
        .setNotBefore(notBeforeSeconds)
        .setExpirationTime(expiresAtSeconds)
        .sign(privateKey);
};

const createHmacToken = async (): Promise<string> =>
    new SignJWT({ sid: SESSION_ID, cid: CUSTOMER_ID, epoch: 7 })
        .setProtectedHeader({ alg: 'HS256', kid: KEY_ID, typ: 'JWT' })
        .setIssuer(ISSUER)
        .setAudience(AUDIENCE)
        .setSubject(USER_ID)
        .setIssuedAt(1_000)
        .setNotBefore(1_000)
        .setExpirationTime(1_300)
        .sign(new TextEncoder().encode('synthetic-hmac-secret'));
