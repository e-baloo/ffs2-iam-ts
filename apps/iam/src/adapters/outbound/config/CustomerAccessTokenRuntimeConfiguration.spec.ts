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
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decodeProtectedHeader } from 'jose';
import { describe, expect, it } from 'vitest';
import { parseUnixTimestampSeconds } from '../../../domain/durations';
import { parseCustomerId, parseMachineClientBindingId, parseServicePrincipalId } from '../../../domain/identifiers';
import { parseUuidV7 } from '../../../types/UuidV7';
import { AtomicCustomerAccessTokenAdapter } from '../crypto/AtomicCustomerAccessTokenAdapter';
import {
    LocalCustomerAccessTokenRuntimeConfigurationAdapter,
    readCustomerAccessTokenRuntimeConfiguration,
} from './CustomerAccessTokenRuntimeConfiguration';

const CONFIG_FILE_ENV = 'IAM_CUSTOMER_ACCESS_TOKEN_RUNTIME_CONFIGURATION_FILE';
const INVALID_CONFIGURATION_MESSAGE = 'IAM customer access-token runtime configuration is invalid.';
const CLAIMS = Object.freeze({
    userId: 'user-runtime-config-test',
    sessionId: parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890af'),
    customerId: parseCustomerId('1000000001'),
    userSecurityEpoch: 0,
    issuedAtSeconds: parseUnixTimestampSeconds(100),
    notBeforeSeconds: parseUnixTimestampSeconds(100),
    expiresAtSeconds: parseUnixTimestampSeconds(200),
});
const MACHINE_CLAIMS = Object.freeze({
    servicePrincipalId: parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890ac'),
    bindingId: parseMachineClientBindingId('018f47a2-7b3c-7def-8abc-1234567890af'),
    resource: 'https://api.example.test/orders',
    permissionIds: Object.freeze(['orders:order.read']),
    tokenId: parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890b0'),
    issuedAtSeconds: parseUnixTimestampSeconds(100),
    notBeforeSeconds: parseUnixTimestampSeconds(100),
    expiresAtSeconds: parseUnixTimestampSeconds(400),
});

describe('CustomerAccessTokenRuntimeConfiguration', () => {
    it('loads one trusted manifest and re-reads it to rotate signer and keyring atomically', async () => {
        await withDirectory(async directory => {
            const oldKey = generateRsaKeyPair();
            const nextKey = generateRsaKeyPair();
            const invalidKey = generateRsaKeyPair();
            const oldPrivateFile = writePrivateKey(directory, 'old-private.pem', oldKey.privateKey);
            const nextPrivateFile = writePrivateKey(directory, 'next-private.pem', nextKey.privateKey);
            const invalidPrivateFile = writePrivateKey(directory, 'invalid-private.pem', invalidKey.privateKey);
            const oldJwksFile = writeJwks(directory, 'old-jwks.json', [asJwk('iam-key-v1', oldKey.publicKey)]);
            const overlapJwksFile = writeJwks(directory, 'overlap-jwks.json', [
                asJwk('iam-key-v1', oldKey.publicKey),
                asJwk('iam-key-v2', nextKey.publicKey),
            ]);
            const manifestFile = join(directory, 'active-token-keys.json');
            writeManifest(manifestFile, {
                issuer: 'https://iam.example.test',
                audience: 'ffs2-api',
                keyId: 'iam-key-v1',
                privateKeyFile: oldPrivateFile,
                verificationJwksFile: oldJwksFile,
            });
            const environment = { [CONFIG_FILE_ENV]: manifestFile } as NodeJS.ProcessEnv;
            const initialConfiguration = readCustomerAccessTokenRuntimeConfiguration(environment);
            const runtime = new AtomicCustomerAccessTokenAdapter(initialConfiguration);
            const reload = new LocalCustomerAccessTokenRuntimeConfigurationAdapter(runtime, () => environment);

            const oldToken = await runtime.issueCustomerAccessToken(CLAIMS);
            const oldMachineToken = await runtime.issueMachineAccessToken(MACHINE_CLAIMS);
            writeManifest(manifestFile, {
                issuer: 'https://iam.example.test',
                audience: 'ffs2-api',
                keyId: 'iam-key-v2',
                privateKeyFile: nextPrivateFile,
                verificationJwksFile: overlapJwksFile,
            });

            reload.reload();

            const nextToken = await runtime.issueCustomerAccessToken(CLAIMS);
            const nextMachineToken = await runtime.issueMachineAccessToken(MACHINE_CLAIMS);
            expect(decodeProtectedHeader(nextToken).kid).toBe('iam-key-v2');
            expect(decodeProtectedHeader(nextMachineToken)).toMatchObject({ kid: 'iam-key-v2', typ: 'at+jwt' });
            await expect(runtime.verifyCustomerAccessToken(oldToken, parseUnixTimestampSeconds(101))).resolves.toMatchObject({
                userId: CLAIMS.userId,
            });
            await expect(runtime.verifyCustomerAccessToken(nextToken, parseUnixTimestampSeconds(101))).resolves.toMatchObject({
                userId: CLAIMS.userId,
            });
            await expect(
                runtime.verifyMachineAccessToken(oldMachineToken, MACHINE_CLAIMS.resource, parseUnixTimestampSeconds(101))
            ).resolves.toMatchObject({ bindingId: MACHINE_CLAIMS.bindingId });
            await expect(
                runtime.verifyMachineAccessToken(nextMachineToken, MACHINE_CLAIMS.resource, parseUnixTimestampSeconds(101))
            ).resolves.toMatchObject({ bindingId: MACHINE_CLAIMS.bindingId });

            writeManifest(manifestFile, {
                issuer: 'https://iam.example.test',
                audience: 'ffs2-api',
                keyId: 'iam-key-v3',
                privateKeyFile: invalidPrivateFile,
                verificationJwksFile: overlapJwksFile,
            });
            expect(() => reload.reload()).toThrow('IAM customer access-token verification configuration is invalid.');
            const tokenAfterRejectedReload = await runtime.issueCustomerAccessToken(CLAIMS);
            const machineTokenAfterRejectedReload = await runtime.issueMachineAccessToken(MACHINE_CLAIMS);
            expect(decodeProtectedHeader(tokenAfterRejectedReload).kid).toBe('iam-key-v2');
            expect(decodeProtectedHeader(machineTokenAfterRejectedReload).kid).toBe('iam-key-v2');
            await expect(runtime.verifyCustomerAccessToken(tokenAfterRejectedReload, parseUnixTimestampSeconds(101))).resolves.toMatchObject({
                userId: CLAIMS.userId,
            });
            await expect(
                runtime.verifyMachineAccessToken(machineTokenAfterRejectedReload, MACHINE_CLAIMS.resource, parseUnixTimestampSeconds(101))
            ).resolves.toMatchObject({ bindingId: MACHINE_CLAIMS.bindingId });
        });
    });

    it('rejects malformed, ambiguous, or oversized manifests without exposing their path', async () => {
        await withDirectory(directory => {
            const manifestFile = join(directory, 'synthetic-sensitive-runtime-path.json');
            writeFileSync(manifestFile, '{invalid', { mode: 0o600 });

            let parseError: unknown;
            try {
                readCustomerAccessTokenRuntimeConfiguration({ [CONFIG_FILE_ENV]: manifestFile });
            } catch (error) {
                parseError = error;
            }
            expect(String(parseError)).toBe(`Error: ${INVALID_CONFIGURATION_MESSAGE}`);
            expect(String(parseError)).not.toContain(manifestFile);

            writeManifest(manifestFile, {
                issuer: 'https://iam.example.test',
                audience: 'ffs2-api',
                keyId: 'iam-key-v1',
                privateKeyFile: '/run/secrets/old.pem',
                verificationJwksFile: '/run/config/keys.json',
                unexpected: true,
            });
            expect(() => readCustomerAccessTokenRuntimeConfiguration({ [CONFIG_FILE_ENV]: manifestFile })).toThrow(
                INVALID_CONFIGURATION_MESSAGE
            );

            expect(() =>
                readCustomerAccessTokenRuntimeConfiguration({
                    [CONFIG_FILE_ENV]: manifestFile,
                    IAM_CUSTOMER_ACCESS_TOKEN_KEY_ID: 'legacy-config-must-not-mix',
                })
            ).toThrow(INVALID_CONFIGURATION_MESSAGE);

            writeFileSync(manifestFile, ' '.repeat(8 * 1024 + 1), { mode: 0o600 });
            expect(() => readCustomerAccessTokenRuntimeConfiguration({ [CONFIG_FILE_ENV]: manifestFile })).toThrow(
                INVALID_CONFIGURATION_MESSAGE
            );
        });
    });

    it('keeps configuration disabled when neither legacy nor manifest settings are present', () => {
        expect(readCustomerAccessTokenRuntimeConfiguration({})).toEqual({ signing: undefined, verification: undefined });
    });
});

const generateRsaKeyPair = () => generateKeyPairSync('rsa', { modulusLength: 2_048 });

const writePrivateKey = (directory: string, name: string, privateKey: KeyObject): string => {
    const filename = join(directory, name);
    writeFileSync(filename, privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
    chmodSync(filename, 0o600);
    return filename;
};

const asJwk = (keyId: string, publicKey: KeyObject) => {
    const jwk = publicKey.export({ format: 'jwk' });
    return { kty: jwk.kty, kid: keyId, use: 'sig', alg: 'RS256', n: jwk.n, e: jwk.e };
};

const writeJwks = (directory: string, name: string, keys: readonly object[]): string => {
    const filename = join(directory, name);
    writeFileSync(filename, JSON.stringify({ keys }), { mode: 0o600 });
    return filename;
};

const writeManifest = (filename: string, manifest: object): void => {
    writeFileSync(filename, JSON.stringify(manifest), { mode: 0o600 });
    chmodSync(filename, 0o600);
};

const withDirectory = async <T>(operation: (directory: string) => Promise<T> | T): Promise<T> => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-runtime-token-config-'));

    try {
        return await operation(directory);
    } finally {
        rmSync(directory, { recursive: true, force: true });
    }
};
