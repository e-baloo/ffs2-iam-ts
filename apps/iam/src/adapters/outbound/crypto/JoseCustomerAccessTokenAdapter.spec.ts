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
import { jwtVerify } from 'jose';
import { describe, expect, it } from 'vitest';
import { parseUnixTimestampSeconds } from '../../../domain/durations';
import { parseCustomerId } from '../../../domain/identifiers';
import { parseUuidV7 } from '../../../types/UuidV7';
import { JoseCustomerAccessTokenAdapter } from './JoseCustomerAccessTokenAdapter';

const ISSUER = 'https://iam.example.test';
const AUDIENCE = 'core-api';
const KEY_ID = 'iam-rs256-v1';

describe('JoseCustomerAccessTokenAdapter', () => {
    it('signs the approved minimal claims with RS256 and a configured key id', async () => {
        const keys = generateKeyPairSync('rsa', { modulusLength: 2_048 });
        const adapter = new JoseCustomerAccessTokenAdapter({
            issuer: ISSUER,
            audience: AUDIENCE,
            keyId: KEY_ID,
            privateKey: keys.privateKey,
        });
        const issuedAtSeconds = parseUnixTimestampSeconds(1_000);
        const token = await adapter.issueCustomerAccessToken({
            userId: 'user-synthetic-1',
            sessionId: parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ad'),
            customerId: parseCustomerId('1000000001'),
            userSecurityEpoch: 7,
            issuedAtSeconds,
            notBeforeSeconds: issuedAtSeconds,
            expiresAtSeconds: parseUnixTimestampSeconds(4_600),
        });
        const verified = await jwtVerify(token, keys.publicKey, {
            algorithms: ['RS256'],
            issuer: ISSUER,
            audience: AUDIENCE,
            currentDate: new Date(1_000_000),
        });

        expect(verified.protectedHeader).toMatchObject({ alg: 'RS256', kid: KEY_ID, typ: 'JWT' });
        expect(verified.payload).toEqual({
            aud: AUDIENCE,
            cid: '1000000001',
            epoch: 7,
            exp: 4_600,
            iat: 1_000,
            iss: ISSUER,
            nbf: 1_000,
            sid: '018f47a2-7b3c-7def-8abc-1234567890ad',
            sub: 'user-synthetic-1',
        });
    });

    it('rejects non-HTTPS issuers, weak/wrong key types and invalid audiences or key ids', () => {
        const rsa = generateKeyPairSync('rsa', { modulusLength: 2_048 });
        const weakRsa = generateKeyPairSync('rsa', { modulusLength: 1_024 });
        const ed25519 = generateKeyPairSync('ed25519');
        const configuration = {
            issuer: ISSUER,
            audience: AUDIENCE,
            keyId: KEY_ID,
            privateKey: rsa.privateKey,
        };

        expect(() => new JoseCustomerAccessTokenAdapter({ ...configuration, issuer: 'http://iam.example.test' })).toThrow(
            'IAM access-token signing configuration is invalid.'
        );
        expect(() => new JoseCustomerAccessTokenAdapter({ ...configuration, audience: 'core api' })).toThrow(
            'IAM access-token signing configuration is invalid.'
        );
        expect(() => new JoseCustomerAccessTokenAdapter({ ...configuration, keyId: 'invalid/key' })).toThrow(
            'IAM access-token signing configuration is invalid.'
        );
        expect(
            () => new JoseCustomerAccessTokenAdapter({ ...configuration, privateKey: weakRsa.privateKey })
        ).toThrow('IAM access-token signing configuration is invalid.');
        expect(
            () => new JoseCustomerAccessTokenAdapter({ ...configuration, privateKey: ed25519.privateKey })
        ).toThrow('IAM access-token signing configuration is invalid.');
    });

    it.each([
        { name: 'non-positive lifetime', issuedAt: 1_000, notBefore: 1_000, expiresAt: 1_000 },
        { name: 'lifetime beyond one hour', issuedAt: 1_000, notBefore: 1_000, expiresAt: 4_601 },
        { name: 'different not-before time', issuedAt: 1_000, notBefore: 1_001, expiresAt: 1_200 },
    ])('rejects $name before signing', async ({ issuedAt, notBefore, expiresAt }) => {
        const keys = generateKeyPairSync('rsa', { modulusLength: 2_048 });
        const adapter = new JoseCustomerAccessTokenAdapter({
            issuer: ISSUER,
            audience: AUDIENCE,
            keyId: KEY_ID,
            privateKey: keys.privateKey,
        });

        await expect(
            adapter.issueCustomerAccessToken({
                userId: 'user-synthetic-1',
                sessionId: parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ad'),
                customerId: parseCustomerId('1000000001'),
                userSecurityEpoch: 7,
                issuedAtSeconds: parseUnixTimestampSeconds(issuedAt),
                notBeforeSeconds: parseUnixTimestampSeconds(notBefore),
                expiresAtSeconds: parseUnixTimestampSeconds(expiresAt),
            })
        ).rejects.toThrow('IAM access-token claims are invalid.');
    });
});
