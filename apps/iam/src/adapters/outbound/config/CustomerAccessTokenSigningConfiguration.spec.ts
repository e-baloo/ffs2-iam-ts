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
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { readCustomerAccessTokenSigningConfiguration } from './CustomerAccessTokenSigningConfiguration';

const configurationEnvironment = (privateKeyFile: string) => ({
    IAM_CUSTOMER_ACCESS_TOKEN_ISSUER: 'https://iam.example.test',
    IAM_CUSTOMER_ACCESS_TOKEN_AUDIENCE: 'ffs2-api',
    IAM_CUSTOMER_ACCESS_TOKEN_KEY_ID: 'iam-signing-key-v1',
    IAM_CUSTOMER_ACCESS_TOKEN_PRIVATE_KEY_FILE: privateKeyFile,
});

describe('readCustomerAccessTokenSigningConfiguration', () => {
    it('keeps signing disabled when no configuration is provided', () => {
        expect(readCustomerAccessTokenSigningConfiguration({})).toBeUndefined();
    });

    it('does not enable signing when shared verifier issuer and audience are the only signing settings', () => {
        expect(
            readCustomerAccessTokenSigningConfiguration({
                IAM_CUSTOMER_ACCESS_TOKEN_ISSUER: 'https://iam.example.test',
                IAM_CUSTOMER_ACCESS_TOKEN_AUDIENCE: 'ffs2-api',
                IAM_CUSTOMER_ACCESS_TOKEN_VERIFICATION_JWKS_FILE: '/run/iam/access-token-jwks.json',
            })
        ).toBeUndefined();
    });

    it('loads a private RSA key from a restricted absolute secret file without returning PEM text', () => {
        withPrivateKeyFile((directory, privateKeyPem) => {
            const privateKeyFile = writePrivateKey(directory, privateKeyPem);
            const configuration = readCustomerAccessTokenSigningConfiguration(
                configurationEnvironment(privateKeyFile)
            );

            expect(configuration).toMatchObject({
                issuer: 'https://iam.example.test',
                audience: 'ffs2-api',
                keyId: 'iam-signing-key-v1',
                privateKey: { type: 'private', asymmetricKeyType: 'rsa' },
            });
            const serializedConfiguration = JSON.stringify(configuration);
            const privateJwk = configuration?.privateKey.export({ format: 'jwk' });

            expect(serializedConfiguration).not.toContain('BEGIN PRIVATE KEY');

            for (const privateMember of [
                privateJwk?.d,
                privateJwk?.p,
                privateJwk?.q,
                privateJwk?.dp,
                privateJwk?.dq,
                privateJwk?.qi,
            ]) {
                if (privateMember !== undefined) {
                    expect(serializedConfiguration).not.toContain(privateMember);
                }
            }
        });
    });

    it('rejects partial, relative, missing, malformed, and insecure file configuration without exposing values', () => {
        withPrivateKeyFile((directory, privateKeyPem) => {
            const privateKeyFile = writePrivateKey(directory, privateKeyPem);
            const sensitivePath = join(directory, 'synthetic-sensitive-key-path');
            const partialEnvironment = {
                IAM_CUSTOMER_ACCESS_TOKEN_PRIVATE_KEY_FILE: sensitivePath,
            };

            expect(() => readCustomerAccessTokenSigningConfiguration(partialEnvironment)).toThrow(
                'IAM customer access-token signing configuration is invalid.'
            );
            expect(() =>
                readCustomerAccessTokenSigningConfiguration({
                    ...configurationEnvironment('relative/private.pem'),
                })
            ).toThrow('IAM customer access-token signing configuration is invalid.');
            expect(() =>
                readCustomerAccessTokenSigningConfiguration(configurationEnvironment(`${privateKeyFile}.missing`))
            ).toThrow('IAM customer access-token signing configuration is invalid.');

            chmodSync(privateKeyFile, 0o644);
            let insecureFileError: unknown;

            try {
                readCustomerAccessTokenSigningConfiguration(configurationEnvironment(privateKeyFile));
            } catch (error) {
                insecureFileError = error;
            }

            expect(String(insecureFileError)).toBe('Error: IAM customer access-token signing configuration is invalid.');
            expect(String(insecureFileError)).not.toContain(privateKeyFile);

            const malformedFile = join(directory, 'malformed.pem');
            writeFileSync(malformedFile, 'synthetic-invalid-private-key', { mode: 0o600 });
            expect(() =>
                readCustomerAccessTokenSigningConfiguration(configurationEnvironment(malformedFile))
            ).toThrow('IAM customer access-token signing configuration is invalid.');
        });
    });
});

const withPrivateKeyFile = (operation: (directory: string, pem: string) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-signing-config-'));

    try {
        const privateKey = generateKeyPairSync('rsa', { modulusLength: 2_048 }).privateKey;
        const pem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
        operation(directory, pem);
    } finally {
        rmSync(directory, { recursive: true, force: true });
    }
};

const writePrivateKey = (directory: string, pem: string): string => {
    const filename = join(directory, 'private.pem');
    writeFileSync(filename, pem, { mode: 0o600 });
    chmodSync(filename, 0o600);
    return filename;
};
