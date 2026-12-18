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
import { decodeProtectedHeader, importJWK, jwtVerify } from 'jose';
import { describe, expect, it } from 'vitest';
import { parseUnixTimestampSeconds } from '../../../domain/durations';
import { parseCustomerId } from '../../../domain/identifiers';
import { parseUuidV7 } from '../../../types/UuidV7';
import type { CustomerAccessTokenRuntimeConfiguration } from './CustomerAccessTokenRuntimeConfiguration';
import { AtomicCustomerAccessTokenAdapter } from './AtomicCustomerAccessTokenAdapter';

const ISSUER = 'https://iam.example.test';
const AUDIENCE = 'ffs2-api';
const USER_ID = 'user-rotation-test';
const SESSION_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ae');
const CUSTOMER_ID = parseCustomerId('1000000001');
const CLAIMS = Object.freeze({
    userId: USER_ID,
    sessionId: SESSION_ID,
    customerId: CUSTOMER_ID,
    userSecurityEpoch: 0,
    issuedAtSeconds: parseUnixTimestampSeconds(100),
    notBeforeSeconds: parseUnixTimestampSeconds(100),
    expiresAtSeconds: parseUnixTimestampSeconds(200),
});

describe('AtomicCustomerAccessTokenAdapter', () => {
    it('switches signer and verifier as one snapshot while preserving overlap keys', async () => {
        const [oldKey, newKey] = [generateRsaKeyPair('iam-key-v1'), generateRsaKeyPair('iam-key-v2')];
        const runtime = new AtomicCustomerAccessTokenAdapter(configuration('iam-key-v1', oldKey, [oldKey]));
        const oldToken = await runtime.issueCustomerAccessToken(CLAIMS);

        runtime.replaceConfiguration(configuration('iam-key-v2', newKey, [oldKey, newKey]));
        const newToken = await runtime.issueCustomerAccessToken(CLAIMS);

        expect(decodeProtectedHeader(newToken).kid).toBe('iam-key-v2');
        await expect(runtime.verifyCustomerAccessToken(oldToken, parseUnixTimestampSeconds(101))).resolves.toMatchObject({
            userId: USER_ID,
            sessionId: SESSION_ID,
        });
        await expect(runtime.verifyCustomerAccessToken(newToken, parseUnixTimestampSeconds(101))).resolves.toMatchObject({
            userId: USER_ID,
            sessionId: SESSION_ID,
        });

        runtime.replaceConfiguration(configuration('iam-key-v2', newKey, [newKey]));
        await expect(runtime.verifyCustomerAccessToken(oldToken, parseUnixTimestampSeconds(101))).resolves.toBeUndefined();
        await expect(runtime.verifyCustomerAccessToken(newToken, parseUnixTimestampSeconds(101))).resolves.toMatchObject({
            userId: USER_ID,
        });
    });

    it('keeps the previous signer and keyring if the replacement pair is inconsistent', async () => {
        const [oldKey, newKey] = [generateRsaKeyPair('iam-key-v1'), generateRsaKeyPair('iam-key-v2')];
        const runtime = new AtomicCustomerAccessTokenAdapter(configuration('iam-key-v1', oldKey, [oldKey]));
        const oldToken = await runtime.issueCustomerAccessToken(CLAIMS);

        expect(() => runtime.replaceConfiguration(configuration('iam-key-v2', newKey, [oldKey]))).toThrow(
            'IAM access-token runtime configuration is invalid.'
        );

        const tokenAfterRejectedReload = await runtime.issueCustomerAccessToken(CLAIMS);
        expect(decodeProtectedHeader(tokenAfterRejectedReload).kid).toBe('iam-key-v1');
        await expect(runtime.verifyCustomerAccessToken(oldToken, parseUnixTimestampSeconds(101))).resolves.toMatchObject({
            userId: USER_ID,
        });
    });

    it('publishes only the public members of the verification keys and follows a rotation and its overlap', () => {
        const [oldKey, newKey] = [generateRsaKeyPair('iam-key-v1'), generateRsaKeyPair('iam-key-v2')];
        const runtime = new AtomicCustomerAccessTokenAdapter(configuration('iam-key-v1', oldKey, [oldKey]));

        expect(runtime.currentPublicKeySet()?.keys.map(key => key.kid)).toEqual(['iam-key-v1']);

        runtime.replaceConfiguration(configuration('iam-key-v2', newKey, [newKey, oldKey]));
        const overlap = runtime.currentPublicKeySet();

        expect(overlap?.keys.map(key => key.kid)).toEqual(['iam-key-v2', 'iam-key-v1']);
        for (const key of overlap?.keys ?? []) {
            expect(Object.keys(key).sort()).toEqual(['alg', 'e', 'kid', 'kty', 'n', 'use']);
            expect(key).toMatchObject({ kty: 'RSA', use: 'sig', alg: 'RS256' });
        }

        runtime.replaceConfiguration(configuration('iam-key-v2', newKey, [newKey]));
        expect(runtime.currentPublicKeySet()?.keys.map(key => key.kid)).toEqual(['iam-key-v2']);
    });

    it('publishes keys that really verify the issued tokens, and keeps the last set if a reload is rejected', async () => {
        const [oldKey, newKey] = [generateRsaKeyPair('iam-key-v1'), generateRsaKeyPair('iam-key-v2')];
        const runtime = new AtomicCustomerAccessTokenAdapter(configuration('iam-key-v1', oldKey, [oldKey]));
        const token = await runtime.issueCustomerAccessToken(CLAIMS);
        const published = runtime.currentPublicKeySet();
        const jwk = published?.keys.find(key => key.kid === decodeProtectedHeader(token).kid);

        // A consumer holding only the published JWK can verify the token (and a modulus swap would not).
        const consumerKey = await importJWK(jwk as never, 'RS256');
        await expect(
            jwtVerify(token, consumerKey, { issuer: ISSUER, audience: AUDIENCE, currentDate: new Date(150_000) })
        ).resolves.toBeDefined();

        expect(() => runtime.replaceConfiguration(configuration('iam-key-v2', newKey, [oldKey]))).toThrow();
        expect(runtime.currentPublicKeySet()).toBe(published);
    });

    it('has no key set without a verification keyring', () => {
        const key = generateRsaKeyPair('iam-key-v1');
        const runtime = new AtomicCustomerAccessTokenAdapter({
            signing: { issuer: ISSUER, audience: AUDIENCE, keyId: 'iam-key-v1', privateKey: key.privateKey },
            verification: undefined,
        });

        expect(runtime.currentPublicKeySet()).toBeUndefined();
    });
});

const configuration = (
    keyId: string,
    signingPair: RsaKeyPair,
    verificationPairs: readonly RsaKeyPair[]
): CustomerAccessTokenRuntimeConfiguration => ({
    signing: {
        issuer: ISSUER,
        audience: AUDIENCE,
        keyId,
        privateKey: signingPair.privateKey,
    },
    verification: {
        issuer: ISSUER,
        audience: AUDIENCE,
        verificationKeys: verificationPairs.map(pair => ({ keyId: pair.keyId, publicKey: pair.publicKey })),
    },
});

const generateRsaKeyPair = (keyId: string): RsaKeyPair => {
    const pair = generateKeyPairSync('rsa', { modulusLength: 2_048 });

    return {
        privateKey: pair.privateKey,
        publicKey: pair.publicKey,
        keyId,
    };
};

type RsaKeyPair = {
    readonly privateKey: KeyObject;
    readonly publicKey: KeyObject;
    readonly keyId: string;
};
