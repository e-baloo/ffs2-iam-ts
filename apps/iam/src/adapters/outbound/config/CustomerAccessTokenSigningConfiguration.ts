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

import { createPrivateKey, type KeyObject } from 'node:crypto';
import { closeSync, fstatSync, openSync, readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import type { JoseCustomerAccessTokenConfiguration } from '../crypto/JoseCustomerAccessTokenAdapter';

const CONFIGURATION_KEYS = Object.freeze([
    'IAM_CUSTOMER_ACCESS_TOKEN_ISSUER',
    'IAM_CUSTOMER_ACCESS_TOKEN_AUDIENCE',
    'IAM_CUSTOMER_ACCESS_TOKEN_KEY_ID',
    'IAM_CUSTOMER_ACCESS_TOKEN_PRIVATE_KEY_FILE',
] as const);
const SIGNING_ACTIVATION_KEYS = Object.freeze([
    'IAM_CUSTOMER_ACCESS_TOKEN_KEY_ID',
    'IAM_CUSTOMER_ACCESS_TOKEN_PRIVATE_KEY_FILE',
] as const);

const INVALID_CONFIGURATION_MESSAGE = 'IAM customer access-token signing configuration is invalid.';

/**
 * Reads a mounted PEM secret into a process-local KeyObject. The private key
 * material is never returned as text, logged, or included in an error.
 */
export const readCustomerAccessTokenSigningConfiguration = (
    environment: NodeJS.ProcessEnv = process.env
): JoseCustomerAccessTokenConfiguration | undefined => {
    if (!SIGNING_ACTIVATION_KEYS.some(key => environment[key] !== undefined)) {
        return undefined;
    }

    const values = Object.fromEntries(CONFIGURATION_KEYS.map(key => [key, environment[key]])) as Record<
        (typeof CONFIGURATION_KEYS)[number],
        string | undefined
    >;

    if (CONFIGURATION_KEYS.some(key => typeof values[key] !== 'string' || values[key]?.length === 0)) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const privateKeyFile = values.IAM_CUSTOMER_ACCESS_TOKEN_PRIVATE_KEY_FILE as string;

    if (privateKeyFile !== privateKeyFile.trim() || !isAbsolute(privateKeyFile)) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    let keyFileDescriptor: number | undefined;
    let keyMaterial: Buffer | undefined;
    let keyFileInvalid = false;

    try {
        keyFileDescriptor = openSync(privateKeyFile, 'r');
        const privateKeyFileStats = fstatSync(keyFileDescriptor);

        if (!privateKeyFileStats.isFile() || (privateKeyFileStats.mode & 0o077) !== 0) {
            throw new Error(INVALID_CONFIGURATION_MESSAGE);
        }

        keyMaterial = readFileSync(keyFileDescriptor);
    } catch {
        keyFileInvalid = true;
    } finally {
        if (keyFileDescriptor !== undefined) {
            try {
                closeSync(keyFileDescriptor);
            } catch {
                keyFileInvalid = true;
            }
        }
    }

    if (keyFileInvalid || keyMaterial === undefined) {
        keyMaterial?.fill(0);
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    let privateKey: KeyObject;

    try {
        privateKey = createPrivateKey({ key: keyMaterial, format: 'pem' });
    } catch {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    } finally {
        keyMaterial.fill(0);
    }

    const modulusLength = privateKey.asymmetricKeyDetails?.modulusLength;

    if (
        privateKey.type !== 'private' ||
        privateKey.asymmetricKeyType !== 'rsa' ||
        !Number.isSafeInteger(modulusLength) ||
        (modulusLength as number) < 2_048
    ) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    return Object.freeze({
        issuer: values.IAM_CUSTOMER_ACCESS_TOKEN_ISSUER as string,
        audience: values.IAM_CUSTOMER_ACCESS_TOKEN_AUDIENCE as string,
        keyId: values.IAM_CUSTOMER_ACCESS_TOKEN_KEY_ID as string,
        privateKey,
    });
};
