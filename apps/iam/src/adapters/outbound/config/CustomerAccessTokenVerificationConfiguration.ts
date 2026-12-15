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

import { createPublicKey, type KeyObject } from 'node:crypto';
import { closeSync, fstatSync, openSync, readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import type { JoseCustomerAccessTokenConfiguration } from '../crypto/JoseCustomerAccessTokenAdapter';
import type {
    CustomerAccessTokenVerificationKey,
    JoseCustomerAccessTokenVerifierConfiguration,
} from '../crypto/JoseCustomerAccessTokenVerifierAdapter';

const CONFIGURATION_KEYS = Object.freeze([
    'IAM_CUSTOMER_ACCESS_TOKEN_ISSUER',
    'IAM_CUSTOMER_ACCESS_TOKEN_AUDIENCE',
    'IAM_CUSTOMER_ACCESS_TOKEN_VERIFICATION_JWKS_FILE',
] as const);
const MAX_JWKS_FILE_BYTES = 64 * 1024;
const MAX_VERIFICATION_KEYS = 16;
const INVALID_CONFIGURATION_MESSAGE = 'IAM customer access-token verification configuration is invalid.';

/**
 * Loads an immutable local JWKS keyring at process startup. The configured
 * signer key must be present in the keyring; retiring keys may overlap it.
 */
export const readCustomerAccessTokenVerificationConfiguration = (
    environment: NodeJS.ProcessEnv = process.env,
    signingConfiguration?: JoseCustomerAccessTokenConfiguration
): JoseCustomerAccessTokenVerifierConfiguration | undefined => {
    if (!CONFIGURATION_KEYS.some(key => environment[key] !== undefined)) {
        return undefined;
    }

    const values = Object.fromEntries(CONFIGURATION_KEYS.map(key => [key, environment[key]])) as Record<
        (typeof CONFIGURATION_KEYS)[number],
        string | undefined
    >;

    if (CONFIGURATION_KEYS.some(key => typeof values[key] !== 'string' || values[key]?.length === 0)) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const issuer = values.IAM_CUSTOMER_ACCESS_TOKEN_ISSUER as string;
    const audience = values.IAM_CUSTOMER_ACCESS_TOKEN_AUDIENCE as string;
    const jwksFilename = values.IAM_CUSTOMER_ACCESS_TOKEN_VERIFICATION_JWKS_FILE as string;

    if (
        issuer !== issuer.trim() ||
        audience.length === 0 ||
        audience.length > 256 ||
        audience !== audience.trim() ||
        /\s/.test(audience) ||
        jwksFilename !== jwksFilename.trim() ||
        !isAbsolute(jwksFilename)
    ) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    let issuerUrl: URL;

    try {
        issuerUrl = new URL(issuer);
    } catch {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    if (
        issuerUrl.protocol !== 'https:' ||
        issuerUrl.username.length > 0 ||
        issuerUrl.password.length > 0 ||
        issuerUrl.search.length > 0 ||
        issuerUrl.hash.length > 0
    ) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    let fileDescriptor: number | undefined;
    let jwksBytes: Buffer | undefined;
    let fileInvalid = false;

    try {
        fileDescriptor = openSync(jwksFilename, 'r');
        const stats = fstatSync(fileDescriptor);

        if (!stats.isFile() || stats.size < 1 || stats.size > MAX_JWKS_FILE_BYTES) {
            throw new Error(INVALID_CONFIGURATION_MESSAGE);
        }

        jwksBytes = readFileSync(fileDescriptor);
    } catch {
        fileInvalid = true;
    } finally {
        if (fileDescriptor !== undefined) {
            try {
                closeSync(fileDescriptor);
            } catch {
                fileInvalid = true;
            }
        }
    }

    if (fileInvalid || jwksBytes === undefined || jwksBytes.length > MAX_JWKS_FILE_BYTES) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    let document: unknown;

    try {
        document = JSON.parse(jwksBytes.toString('utf8')) as unknown;
    } catch {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const verificationKeys = parseJwks(document);

    if (
        signingConfiguration !== undefined &&
        (signingConfiguration.issuer !== issuer ||
            signingConfiguration.audience !== audience ||
            !containsSigningKey(verificationKeys, signingConfiguration))
    ) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    return Object.freeze({
        issuer,
        audience,
        verificationKeys: Object.freeze(verificationKeys),
    });
};

const parseJwks = (document: unknown): CustomerAccessTokenVerificationKey[] => {
    if (!isRecord(document) || !hasExactKeys(document, ['keys']) || !Array.isArray(document.keys)) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    if (document.keys.length < 1 || document.keys.length > MAX_VERIFICATION_KEYS) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const keyIds = new Set<string>();

    return document.keys.map(value => {
        if (
            !isRecord(value) ||
            !hasExactKeys(value, ['kty', 'kid', 'use', 'alg', 'n', 'e']) ||
            value.kty !== 'RSA' ||
            value.use !== 'sig' ||
            value.alg !== 'RS256' ||
            typeof value.kid !== 'string' ||
            !/^[A-Za-z0-9._-]{1,128}$/.test(value.kid) ||
            keyIds.has(value.kid) ||
            typeof value.n !== 'string' ||
            !/^[A-Za-z0-9_-]+$/.test(value.n) ||
            typeof value.e !== 'string' ||
            !/^[A-Za-z0-9_-]+$/.test(value.e)
        ) {
            throw new Error(INVALID_CONFIGURATION_MESSAGE);
        }

        keyIds.add(value.kid);

        let publicKey: KeyObject;

        try {
            publicKey = createPublicKey({
                key: { kty: 'RSA', n: value.n, e: value.e },
                format: 'jwk',
            });
        } catch {
            throw new Error(INVALID_CONFIGURATION_MESSAGE);
        }

        const modulusLength = publicKey.asymmetricKeyDetails?.modulusLength;

        if (
            publicKey.type !== 'public' ||
            publicKey.asymmetricKeyType !== 'rsa' ||
            !Number.isSafeInteger(modulusLength) ||
            (modulusLength as number) < 2_048
        ) {
            throw new Error(INVALID_CONFIGURATION_MESSAGE);
        }

        return Object.freeze({ keyId: value.kid, publicKey });
    });
};

const containsSigningKey = (
    verificationKeys: readonly CustomerAccessTokenVerificationKey[],
    signingConfiguration: JoseCustomerAccessTokenConfiguration
): boolean => {
    const verificationKey = verificationKeys.find(({ keyId }) => keyId === signingConfiguration.keyId);

    if (verificationKey === undefined) {
        return false;
    }

    try {
        const signingPublicJwk = createPublicKey(signingConfiguration.privateKey).export({ format: 'jwk' });
        const verificationPublicJwk = verificationKey.publicKey.export({ format: 'jwk' });

        return (
            signingPublicJwk.kty === 'RSA' &&
            verificationPublicJwk.kty === 'RSA' &&
            signingPublicJwk.n === verificationPublicJwk.n &&
            signingPublicJwk.e === verificationPublicJwk.e
        );
    } catch {
        return false;
    }
};

const isRecord = (value: unknown): value is Record<string, unknown> =>
    typeof value === 'object' && value !== null && !Array.isArray(value);

const hasExactKeys = (value: object, requiredKeys: readonly string[]): boolean => {
    const keys = Object.keys(value);
    return keys.length === requiredKeys.length && requiredKeys.every(key => Object.hasOwn(value, key));
};
