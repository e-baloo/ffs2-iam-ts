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
import { decodeJwt, decodeProtectedHeader, SignJWT } from 'jose';
import { describe, expect, it } from 'vitest';
import { parseUnixTimestampSeconds } from '../../../domain/durations';
import { parseMachineClientBindingId, parseServicePrincipalId } from '../../../domain/identifiers';
import { parseUuidV7 } from '../../../types/UuidV7';
import { JoseMachineAccessTokenAdapter } from './JoseMachineAccessTokenAdapter';

const ISSUER = 'https://iam.example.test';
const RESOURCE = 'https://api.example.test/orders';
const KEY_ID = 'iam-key-v1';
const SERVICE_PRINCIPAL_ID = parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890ac');
const BINDING_ID = parseMachineClientBindingId('018f47a2-7b3c-7def-8abc-1234567890af');
const TOKEN_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890b0');
const ISSUED_AT = parseUnixTimestampSeconds(1_000);

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2_048 });
const subject = new JoseMachineAccessTokenAdapter({
    issuer: ISSUER,
    keyId: KEY_ID,
    privateKey,
    verificationKeys: [{ keyId: KEY_ID, publicKey }],
});

describe('JoseMachineAccessTokenAdapter', () => {
    it('issues a distinct IAM RS256 machine token with exact audience, PermissionId ceiling, and IAM binding id', async () => {
        const token = await subject.issueMachineAccessToken({
            servicePrincipalId: SERVICE_PRINCIPAL_ID,
            bindingId: BINDING_ID,
            resource: RESOURCE,
            permissionIds: ['orders:order.read', 'orders:order.write'],
            tokenId: TOKEN_ID,
            issuedAtSeconds: ISSUED_AT,
            notBeforeSeconds: ISSUED_AT,
            expiresAtSeconds: parseUnixTimestampSeconds(1_300),
        });

        expect(decodeProtectedHeader(token)).toEqual({ alg: 'RS256', kid: KEY_ID, typ: 'at+jwt' });
        expect(decodeJwt(token)).toEqual({
            iss: ISSUER,
            aud: RESOURCE,
            sub: SERVICE_PRINCIPAL_ID,
            bid: BINDING_ID,
            scope: 'orders:order.read orders:order.write',
            jti: TOKEN_ID,
            iat: 1_000,
            nbf: 1_000,
            exp: 1_300,
        });

        await expect(subject.verifyMachineAccessToken(token, RESOURCE, parseUnixTimestampSeconds(1_100))).resolves.toEqual({
            servicePrincipalId: SERVICE_PRINCIPAL_ID,
            bindingId: BINDING_ID,
            resource: RESOURCE,
            permissionIds: ['orders:order.read', 'orders:order.write'],
            tokenId: TOKEN_ID,
            issuedAtSeconds: ISSUED_AT,
            notBeforeSeconds: ISSUED_AT,
            expiresAtSeconds: parseUnixTimestampSeconds(1_300),
        });
    });

    it('enforces the exact resource and keeps a retired-binding identifier in the verified claims', async () => {
        const token = await issueToken();

        await expect(subject.verifyMachineAccessToken(token, 'https://api.example.test/other', parseUnixTimestampSeconds(1_100)))
            .resolves.toBeUndefined();
        await expect(subject.verifyMachineAccessToken(token, RESOURCE, parseUnixTimestampSeconds(1_300)))
            .resolves.toMatchObject({ bindingId: BINDING_ID });
    });

    it('accepts only the configured clock tolerance around expiry', async () => {
        const token = await issueToken();

        await expect(subject.verifyMachineAccessToken(token, RESOURCE, parseUnixTimestampSeconds(1_329)))
            .resolves.toBeDefined();
        await expect(subject.verifyMachineAccessToken(token, RESOURCE, parseUnixTimestampSeconds(1_330)))
            .resolves.toBeUndefined();
    });

    it.each([
        ['wrong token purpose', { typ: 'JWT' }, {}],
        ['extra customer claim', {}, { cid: '1000000001' }],
        ['provider client identifier claim', {}, { client_id: 'keycloak-client' }],
        ['multi-resource audience', {}, { aud: [RESOURCE, 'https://api.example.test/other'] }],
        ['wrong issuer', {}, { iss: 'https://other.example.test' }],
        ['wrong IAM binding type', {}, { bid: 'not-a-uuid' }],
        ['unknown scope', {}, { scope: 'orders:order.*' }],
        ['wrong token lifetime', {}, { exp: 1_301 }],
    ])('rejects %s', async (_description, headerOverrides, claimOverrides) => {
        const token = await signToken(privateKey, headerOverrides, claimOverrides);
        await expect(subject.verifyMachineAccessToken(token, RESOURCE, parseUnixTimestampSeconds(1_100))).resolves.toBeUndefined();
    });

    it('rejects tokens signed with an unknown key or non-RS256 algorithm', async () => {
        const { privateKey: otherPrivateKey } = generateKeyPairSync('rsa', { modulusLength: 2_048 });
        const wrongKeyToken = await signToken(otherPrivateKey, {}, {});
        const wrongAlgorithmToken = await signToken(privateKey, { alg: 'RS384' }, {});

        await expect(subject.verifyMachineAccessToken(wrongKeyToken, RESOURCE, parseUnixTimestampSeconds(1_100)))
            .resolves.toBeUndefined();
        await expect(subject.verifyMachineAccessToken(wrongAlgorithmToken, RESOURCE, parseUnixTimestampSeconds(1_100)))
            .resolves.toBeUndefined();
    });

    it('rejects invalid signing inputs and malformed verifier configuration', async () => {
        await expect(
            subject.issueMachineAccessToken({
                servicePrincipalId: SERVICE_PRINCIPAL_ID,
                bindingId: BINDING_ID,
                resource: RESOURCE,
                permissionIds: ['orders:order.read', 'orders:order.read'],
                tokenId: TOKEN_ID,
                issuedAtSeconds: ISSUED_AT,
                notBeforeSeconds: ISSUED_AT,
                expiresAtSeconds: parseUnixTimestampSeconds(1_300),
            })
        ).rejects.toThrow('IAM machine access-token claims are invalid.');

        expect(
            () => new JoseMachineAccessTokenAdapter({ issuer: 'http://iam.example.test', keyId: KEY_ID, privateKey })
        ).toThrow('IAM machine access-token configuration is invalid.');
    });
});

const issueToken = (): Promise<string> =>
    subject.issueMachineAccessToken({
        servicePrincipalId: SERVICE_PRINCIPAL_ID,
        bindingId: BINDING_ID,
        resource: RESOURCE,
        permissionIds: ['orders:order.read'],
        tokenId: TOKEN_ID,
        issuedAtSeconds: ISSUED_AT,
        notBeforeSeconds: ISSUED_AT,
        expiresAtSeconds: parseUnixTimestampSeconds(1_300),
    });

const signToken = (
    key: KeyObject,
    headerOverrides: Record<string, unknown>,
    claimOverrides: Record<string, unknown>
): Promise<string> => {
    const header = { alg: 'RS256', kid: KEY_ID, typ: 'at+jwt', ...headerOverrides };
    const claims = {
        iss: ISSUER,
        aud: RESOURCE,
        sub: SERVICE_PRINCIPAL_ID,
        bid: BINDING_ID,
        scope: 'orders:order.read',
        jti: TOKEN_ID,
        iat: 1_000,
        nbf: 1_000,
        exp: 1_300,
        ...claimOverrides,
    };

    return new SignJWT(claims).setProtectedHeader(header).sign(key);
};
