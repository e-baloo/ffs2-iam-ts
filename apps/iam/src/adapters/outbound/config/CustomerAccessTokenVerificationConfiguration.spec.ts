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
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { JoseCustomerAccessTokenConfiguration } from '../crypto/JoseCustomerAccessTokenAdapter';
import { readCustomerAccessTokenVerificationConfiguration } from './CustomerAccessTokenVerificationConfiguration';

const ISSUER = 'https://iam.example.test';
const AUDIENCE = 'ffs2-api';
const CURRENT_KEY_ID = 'iam-signing-key-v2';
const RETIRING_KEY_ID = 'iam-signing-key-v1';
const INVALID_CONFIGURATION_MESSAGE = 'IAM customer access-token verification configuration is invalid.';

describe('readCustomerAccessTokenVerificationConfiguration', () => {
    it('keeps verification disabled without configuration and loads current plus retiring keys', () => {
        expect(readCustomerAccessTokenVerificationConfiguration({})).toBeUndefined();

        withKeyPairs(2, keyPairs => {
            const current = requireKeyPair(keyPairs[0]);
            const retiring = requireKeyPair(keyPairs[1]);

            withJwksFile([asJwk(CURRENT_KEY_ID, current.publicKey), asJwk(RETIRING_KEY_ID, retiring.publicKey)], filename => {
                const verifierOnly = readCustomerAccessTokenVerificationConfiguration(verificationEnvironment(filename));
                const configuration = readCustomerAccessTokenVerificationConfiguration(
                    verificationEnvironment(filename),
                    signingConfiguration(CURRENT_KEY_ID, current.privateKey)
                );

                expect(verifierOnly?.verificationKeys.map(({ keyId }) => keyId)).toEqual([
                    CURRENT_KEY_ID,
                    RETIRING_KEY_ID,
                ]);
                expect(configuration?.issuer).toBe(ISSUER);
                expect(configuration?.audience).toBe(AUDIENCE);
                expect(configuration?.verificationKeys.map(({ keyId }) => keyId)).toEqual([
                    CURRENT_KEY_ID,
                    RETIRING_KEY_ID,
                ]);
                expect(configuration?.verificationKeys.every(({ publicKey }) => publicKey.type === 'public')).toBe(true);
                expect(Object.isFrozen(configuration)).toBe(true);
                expect(Object.isFrozen(configuration?.verificationKeys)).toBe(true);
            });
        });
    });

    it('rejects partial, relative, missing, malformed, oversized, or non-HTTPS configuration generically', () => {
        expect(() =>
            readCustomerAccessTokenVerificationConfiguration({
                IAM_CUSTOMER_ACCESS_TOKEN_ISSUER: ISSUER,
            })
        ).toThrow(INVALID_CONFIGURATION_MESSAGE);

        withJwksFile([asJwk(CURRENT_KEY_ID)], filename => {
            expect(() =>
                readCustomerAccessTokenVerificationConfiguration({
                    ...verificationEnvironment('relative/jwks.json'),
                })
            ).toThrow(INVALID_CONFIGURATION_MESSAGE);

            expect(() =>
                readCustomerAccessTokenVerificationConfiguration(
                    verificationEnvironment(`${filename}.missing`)
                )
            ).toThrow(INVALID_CONFIGURATION_MESSAGE);

            expect(() =>
                readCustomerAccessTokenVerificationConfiguration({
                    ...verificationEnvironment(filename),
                    IAM_CUSTOMER_ACCESS_TOKEN_ISSUER: 'http://iam.example.test',
                })
            ).toThrow(INVALID_CONFIGURATION_MESSAGE);

            expect(() =>
                readCustomerAccessTokenVerificationConfiguration({
                    ...verificationEnvironment(filename),
                    IAM_CUSTOMER_ACCESS_TOKEN_AUDIENCE: ' ffs2-api ',
                })
            ).toThrow(INVALID_CONFIGURATION_MESSAGE);
        });

        withRawJwksFile('not-json', filename => {
            expect(() =>
                readCustomerAccessTokenVerificationConfiguration(verificationEnvironment(filename))
            ).toThrow(INVALID_CONFIGURATION_MESSAGE);
        });

        withRawJwksFile(' '.repeat(64 * 1024 + 1), filename => {
            expect(() =>
                readCustomerAccessTokenVerificationConfiguration(verificationEnvironment(filename))
            ).toThrow(INVALID_CONFIGURATION_MESSAGE);
        });
    });

    it('rejects duplicate ids, unexpected/private fields, unsupported algorithms, and invalid RSA keys', () => {
        withKeyPairs(1, keyPairs => {
            const keyPair = requireKeyPair(keyPairs[0]);
            const jwk = asJwk(CURRENT_KEY_ID, keyPair.publicKey);

            withJwksFile([jwk, jwk], filename => {
                expect(() =>
                    readCustomerAccessTokenVerificationConfiguration(verificationEnvironment(filename))
                ).toThrow(INVALID_CONFIGURATION_MESSAGE);
            });

            withJwksFile([{ ...jwk, d: 'must-not-be-private-material' }], filename => {
                expect(() =>
                    readCustomerAccessTokenVerificationConfiguration(verificationEnvironment(filename))
                ).toThrow(INVALID_CONFIGURATION_MESSAGE);
            });

            withJwksFile([{ ...jwk, x5c: ['unexpected-certificate-chain'] }], filename => {
                expect(() =>
                    readCustomerAccessTokenVerificationConfiguration(verificationEnvironment(filename))
                ).toThrow(INVALID_CONFIGURATION_MESSAGE);
            });

            withJwksFile([{ ...jwk, alg: 'PS256' }], filename => {
                expect(() =>
                    readCustomerAccessTokenVerificationConfiguration(verificationEnvironment(filename))
                ).toThrow(INVALID_CONFIGURATION_MESSAGE);
            });

            withJwksFile([{ ...jwk, n: 'invalid-modulus' }], filename => {
                expect(() =>
                    readCustomerAccessTokenVerificationConfiguration(verificationEnvironment(filename))
                ).toThrow(INVALID_CONFIGURATION_MESSAGE);
            });

            withJwksFile(
                Array.from({ length: 17 }, (_, index) => ({ ...jwk, kid: `iam-key-${index}` })),
                filename => {
                    expect(() =>
                        readCustomerAccessTokenVerificationConfiguration(verificationEnvironment(filename))
                    ).toThrow(INVALID_CONFIGURATION_MESSAGE);
                }
            );
        });
    });

    it('requires the configured signing kid and public key to match an entry in the verifier keyring', () => {
        withKeyPairs(2, keyPairs => {
            const current = requireKeyPair(keyPairs[0]);
            const unrelated = requireKeyPair(keyPairs[1]);

            withJwksFile([asJwk(RETIRING_KEY_ID, unrelated.publicKey)], filename => {
                expect(() =>
                    readCustomerAccessTokenVerificationConfiguration(
                        verificationEnvironment(filename),
                        signingConfiguration(CURRENT_KEY_ID, current.privateKey)
                    )
                ).toThrow(INVALID_CONFIGURATION_MESSAGE);
            });

            withJwksFile([asJwk(CURRENT_KEY_ID, unrelated.publicKey)], filename => {
                expect(() =>
                    readCustomerAccessTokenVerificationConfiguration(
                        verificationEnvironment(filename),
                        signingConfiguration(CURRENT_KEY_ID, current.privateKey)
                    )
                ).toThrow(INVALID_CONFIGURATION_MESSAGE);
            });

            withJwksFile([asJwk(CURRENT_KEY_ID, current.publicKey)], filename => {
                expect(() =>
                    readCustomerAccessTokenVerificationConfiguration(verificationEnvironment(filename), {
                        ...signingConfiguration(CURRENT_KEY_ID, current.privateKey),
                        issuer: 'https://other.example.test',
                    })
                ).toThrow(INVALID_CONFIGURATION_MESSAGE);
            });
        });
    });
});

const verificationEnvironment = (filename: string): NodeJS.ProcessEnv => ({
    IAM_CUSTOMER_ACCESS_TOKEN_ISSUER: ISSUER,
    IAM_CUSTOMER_ACCESS_TOKEN_AUDIENCE: AUDIENCE,
    IAM_CUSTOMER_ACCESS_TOKEN_VERIFICATION_JWKS_FILE: filename,
});

const signingConfiguration = (keyId: string, privateKey: KeyObject): JoseCustomerAccessTokenConfiguration => ({
    issuer: ISSUER,
    audience: AUDIENCE,
    keyId,
    privateKey,
});

const asJwk = (
    keyId: string,
    publicKey: KeyObject = generateRsaKeyPair().publicKey
) => {
    const jwk = publicKey.export({ format: 'jwk' });
    return { kty: jwk.kty, kid: keyId, use: 'sig', alg: 'RS256', n: jwk.n, e: jwk.e };
};

const withKeyPairs = (count: number, operation: (keyPairs: RsaKeyPair[]) => void): void => {
    operation(Array.from({ length: count }, generateRsaKeyPair));
};

const requireKeyPair = (keyPair: RsaKeyPair | undefined): RsaKeyPair => {
    if (keyPair === undefined) {
        throw new Error('The RSA key-pair test fixture is incomplete.');
    }

    return keyPair;
};

const generateRsaKeyPair = () => generateKeyPairSync('rsa', { modulusLength: 2_048 });
type RsaKeyPair = ReturnType<typeof generateRsaKeyPair>;

const withJwksFile = (keys: readonly object[], operation: (filename: string) => void): void => {
    withRawJwksFile(JSON.stringify({ keys }), operation);
};

const withRawJwksFile = (contents: string, operation: (filename: string) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-access-token-jwks-'));
    const filename = join(directory, 'verification-jwks.json');

    try {
        writeFileSync(filename, contents, { mode: 0o600 });
        operation(filename);
    } finally {
        rmSync(directory, { recursive: true, force: true });
    }
};
