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

import { generateKeyPairSync } from 'node:crypto';
import { SignJWT } from 'jose';
import { describe, expect, it } from 'vitest';
import { parseUnixTimestampSeconds } from '../../../domain/durations';
import { parseCustomerId } from '../../../domain/identifiers';
import { parseUuidV7 } from '../../../types/UuidV7';
import { JoseCustomerAccessTokenAdapter } from './JoseCustomerAccessTokenAdapter';
import { JoseCustomerAccessTokenVerifierAdapter } from './JoseCustomerAccessTokenVerifierAdapter';
import { JoseOperatorAccessTokenAdapter } from './JoseOperatorAccessTokenAdapter';
import { JoseOperatorAccessTokenVerifierAdapter } from './JoseOperatorAccessTokenVerifierAdapter';

const ISSUER = 'https://iam.example.test';
const OPERATOR_AUDIENCE = 'ffs2-iam-operator';
const CUSTOMER_AUDIENCE = 'core-api';
const KEY_ID = 'iam-rs256-v1';
const SESSION_ID = '018f47a2-7b3c-7def-8abc-1234567890ad';
const keyPair = generateKeyPairSync('rsa', { modulusLength: 2_048 });
const claims = {
    userId: 'operator-1',
    sessionId: parseUuidV7(SESSION_ID),
    userSecurityEpoch: 3,
    issuedAtSeconds: parseUnixTimestampSeconds(1_000),
    notBeforeSeconds: parseUnixTimestampSeconds(1_000),
    expiresAtSeconds: parseUnixTimestampSeconds(1_300),
};
const signer = new JoseOperatorAccessTokenAdapter({
    issuer: ISSUER,
    audience: OPERATOR_AUDIENCE,
    keyId: KEY_ID,
    privateKey: keyPair.privateKey,
});
const verifier = new JoseOperatorAccessTokenVerifierAdapter({
    issuer: ISSUER,
    audience: OPERATOR_AUDIENCE,
    verificationKeys: [{ keyId: KEY_ID, publicKey: keyPair.publicKey }],
});
const now = parseUnixTimestampSeconds(1_000);

describe('operator access-token profile', () => {
    it('round-trips the exact operator claims, which carry no customer', async () => {
        const token = await signer.issueOperatorAccessToken(claims);

        await expect(verifier.verifyOperatorAccessToken(token, now)).resolves.toEqual(claims);
        expect(JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString())).not.toHaveProperty('cid');
    });

    it('keeps the customer and operator profiles mutually unusable even with the same issuer and key', async () => {
        const operatorToken = await signer.issueOperatorAccessToken(claims);
        const customerToken = await new JoseCustomerAccessTokenAdapter({
            issuer: ISSUER,
            audience: CUSTOMER_AUDIENCE,
            keyId: KEY_ID,
            privateKey: keyPair.privateKey,
        }).issueCustomerAccessToken({ ...claims, customerId: parseCustomerId('1000000001') });
        const customerVerifier = new JoseCustomerAccessTokenVerifierAdapter({
            issuer: ISSUER,
            audience: CUSTOMER_AUDIENCE,
            verificationKeys: [{ keyId: KEY_ID, publicKey: keyPair.publicKey }],
        });

        await expect(customerVerifier.verifyCustomerAccessToken(operatorToken, now)).resolves.toBeUndefined();
        await expect(verifier.verifyOperatorAccessToken(customerToken, now)).resolves.toBeUndefined();
        await expect(customerVerifier.verifyCustomerAccessToken(customerToken, now)).resolves.toMatchObject({
            customerId: '1000000001',
        });
    });

    it('rejects a token that carries a customer even under the operator audience', async () => {
        const token = await sign({ cid: '1000000001' });

        await expect(verifier.verifyOperatorAccessToken(token, now)).resolves.toBeUndefined();
    });

    it.each([
        { name: 'wrong audience', options: { audience: CUSTOMER_AUDIENCE } },
        { name: 'audience array containing the trusted audience', options: { audience: [OPERATOR_AUDIENCE, 'other'] } },
        { name: 'unexpected claim', options: { payload: { role: 'admin' } } },
        { name: 'future not-before', options: { notBefore: 1_001 } },
        { name: 'more than one hour', options: { expiresAt: 4_601 } },
        { name: 'invalid session id', options: { payload: { sid: 'not-a-uuid' } } },
        { name: 'negative epoch', options: { payload: { epoch: -1 } } },
        { name: 'unknown key id', options: { keyId: 'untrusted' } },
        { name: 'foreign token type', options: { header: { typ: 'at+jwt' } } },
        { name: 'extra header', options: { header: { jku: 'https://attacker.example/jwks' } } },
    ])('fails closed for $name', async ({ options }) => {
        await expect(verifier.verifyOperatorAccessToken(await sign({}, options), now)).resolves.toBeUndefined();
    });

    it('fails closed for expired, future-issued, malformed and oversized tokens', async () => {
        const token = await signer.issueOperatorAccessToken(claims);

        await expect(verifier.verifyOperatorAccessToken(token, parseUnixTimestampSeconds(1_300))).resolves.toBeUndefined();
        await expect(verifier.verifyOperatorAccessToken(token, parseUnixTimestampSeconds(999))).resolves.toBeUndefined();
        await expect(verifier.verifyOperatorAccessToken('', now)).resolves.toBeUndefined();
        await expect(verifier.verifyOperatorAccessToken('a.b.c', now)).resolves.toBeUndefined();
        await expect(verifier.verifyOperatorAccessToken('x'.repeat(16_385), now)).resolves.toBeUndefined();
    });

    it('refuses invalid signing claims and configuration', async () => {
        await expect(signer.issueOperatorAccessToken({ ...claims, userId: ' ' })).rejects.toThrow();
        await expect(signer.issueOperatorAccessToken({ ...claims, expiresAtSeconds: parseUnixTimestampSeconds(4_601) })).rejects.toThrow();
        await expect(signer.issueOperatorAccessToken({ ...claims, notBeforeSeconds: parseUnixTimestampSeconds(999) })).rejects.toThrow();
        expect(
            () => new JoseOperatorAccessTokenAdapter({ issuer: 'http://iam.example.test', audience: 'a', keyId: KEY_ID, privateKey: keyPair.privateKey })
        ).toThrow(TypeError);
        expect(
            () => new JoseOperatorAccessTokenAdapter({ issuer: ISSUER, audience: 'has space', keyId: KEY_ID, privateKey: keyPair.privateKey })
        ).toThrow(TypeError);
        expect(
            () => new JoseOperatorAccessTokenVerifierAdapter({ issuer: ISSUER, audience: OPERATOR_AUDIENCE, verificationKeys: [] })
        ).toThrow(TypeError);
    });
});

const sign = (
    extra: Record<string, unknown>,
    options: {
        audience?: string | string[];
        payload?: Record<string, unknown>;
        notBefore?: number;
        expiresAt?: number;
        keyId?: string;
        header?: Record<string, unknown>;
    } = {}
): Promise<string> =>
    new SignJWT({ sid: SESSION_ID, epoch: 3, ...extra, ...options.payload })
        .setProtectedHeader({ alg: 'RS256', kid: options.keyId ?? KEY_ID, typ: 'JWT', ...options.header })
        .setIssuer(ISSUER)
        .setAudience(options.audience ?? OPERATOR_AUDIENCE)
        .setSubject('operator-1')
        .setIssuedAt(1_000)
        .setNotBefore(options.notBefore ?? 1_000)
        .setExpirationTime(options.expiresAt ?? 1_300)
        .sign(keyPair.privateKey);
