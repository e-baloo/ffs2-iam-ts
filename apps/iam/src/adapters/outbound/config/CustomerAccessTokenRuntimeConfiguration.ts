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

import { closeSync, fstatSync, openSync, readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import type { CustomerAccessTokenRuntimeConfigurationPort } from '../../../application/ports/CustomerAccessTokenRuntimeConfigurationPort';
import type { CustomerAccessTokenVerifierPort, CustomerAccessTokenPort } from '../../../application/ports/CustomerAccessTokenPort';
import { AtomicCustomerAccessTokenAdapter } from '../crypto/AtomicCustomerAccessTokenAdapter';
import type { CustomerAccessTokenRuntimeConfiguration } from '../crypto/CustomerAccessTokenRuntimeConfiguration';
import { readCustomerAccessTokenSigningConfiguration } from './CustomerAccessTokenSigningConfiguration';
import { readCustomerAccessTokenVerificationConfiguration } from './CustomerAccessTokenVerificationConfiguration';

const RUNTIME_CONFIGURATION_FILE = 'IAM_CUSTOMER_ACCESS_TOKEN_RUNTIME_CONFIGURATION_FILE';
const MAX_RUNTIME_CONFIGURATION_BYTES = 8 * 1024;
const INVALID_CONFIGURATION_MESSAGE = 'IAM customer access-token runtime configuration is invalid.';
const SIGNING_KEYS = Object.freeze([
    'IAM_CUSTOMER_ACCESS_TOKEN_ISSUER',
    'IAM_CUSTOMER_ACCESS_TOKEN_AUDIENCE',
    'IAM_CUSTOMER_ACCESS_TOKEN_KEY_ID',
    'IAM_CUSTOMER_ACCESS_TOKEN_PRIVATE_KEY_FILE',
]);
const VERIFICATION_KEYS = Object.freeze([
    'IAM_CUSTOMER_ACCESS_TOKEN_ISSUER',
    'IAM_CUSTOMER_ACCESS_TOKEN_AUDIENCE',
    'IAM_CUSTOMER_ACCESS_TOKEN_VERIFICATION_JWKS_FILE',
]);

/** Reads trusted configuration into a complete, validated signer/keyring pair. */
export const readCustomerAccessTokenRuntimeConfiguration = (
    environment: NodeJS.ProcessEnv = process.env
): CustomerAccessTokenRuntimeConfiguration => {
    const effectiveEnvironment = readEffectiveEnvironment(environment);
    const signing = readCustomerAccessTokenSigningConfiguration(effectiveEnvironment);
    const verification = readCustomerAccessTokenVerificationConfiguration(effectiveEnvironment, signing);

    return Object.freeze({ signing, verification });
};

/** Reloads only after both candidate adapters have been constructed and validated. */
export class LocalCustomerAccessTokenRuntimeConfigurationAdapter implements CustomerAccessTokenRuntimeConfigurationPort {
    constructor(
        private readonly accessTokens: AtomicCustomerAccessTokenAdapter,
        private readonly environment: () => NodeJS.ProcessEnv = () => process.env
    ) {}

    reload(): void {
        const configuration = readCustomerAccessTokenRuntimeConfiguration(this.environment());

        if (configuration.signing === undefined && configuration.verification === undefined) {
            throw new Error(INVALID_CONFIGURATION_MESSAGE);
        }

        this.accessTokens.replaceConfiguration(configuration);
    }
}

/** Keeps the existing signer/verifier DI contracts available for internal consumers. */
export const configuredSigner = (
    runtime: AtomicCustomerAccessTokenAdapter | null
): CustomerAccessTokenPort | null => (runtime?.hasSigner === true ? runtime : null);

export const configuredVerifier = (
    runtime: AtomicCustomerAccessTokenAdapter | null
): CustomerAccessTokenVerifierPort | null => (runtime?.hasVerifier === true ? runtime : null);

export const createAccessTokenRuntime = (
    configuration: CustomerAccessTokenRuntimeConfiguration
): AtomicCustomerAccessTokenAdapter | null =>
    configuration.signing === undefined && configuration.verification === undefined
        ? null
        : new AtomicCustomerAccessTokenAdapter(configuration);

const readEffectiveEnvironment = (environment: NodeJS.ProcessEnv): NodeJS.ProcessEnv => {
    const filename = environment[RUNTIME_CONFIGURATION_FILE];

    if (filename === undefined) {
        return environment;
    }

    if (
        filename.length === 0 ||
        filename !== filename.trim() ||
        !isAbsolute(filename) ||
        [...SIGNING_KEYS, ...VERIFICATION_KEYS].some(key => environment[key] !== undefined)
    ) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const configuration = parseRuntimeConfigurationFile(filename);

    return Object.freeze({
        ...environment,
        IAM_CUSTOMER_ACCESS_TOKEN_ISSUER: configuration.issuer,
        IAM_CUSTOMER_ACCESS_TOKEN_AUDIENCE: configuration.audience,
        IAM_CUSTOMER_ACCESS_TOKEN_KEY_ID: configuration.keyId,
        IAM_CUSTOMER_ACCESS_TOKEN_PRIVATE_KEY_FILE: configuration.privateKeyFile,
        IAM_CUSTOMER_ACCESS_TOKEN_VERIFICATION_JWKS_FILE: configuration.verificationJwksFile,
    });
};

const parseRuntimeConfigurationFile = (filename: string): RuntimeConfigurationFile => {
    let fileDescriptor: number | undefined;
    let contents: Buffer | undefined;
    let invalid = false;

    try {
        fileDescriptor = openSync(filename, 'r');
        const stats = fstatSync(fileDescriptor);

        if (!stats.isFile() || stats.size < 1 || stats.size > MAX_RUNTIME_CONFIGURATION_BYTES) {
            throw new Error(INVALID_CONFIGURATION_MESSAGE);
        }

        contents = readFileSync(fileDescriptor);
    } catch {
        invalid = true;
    } finally {
        if (fileDescriptor !== undefined) {
            try {
                closeSync(fileDescriptor);
            } catch {
                invalid = true;
            }
        }
    }

    if (invalid || contents === undefined || contents.length > MAX_RUNTIME_CONFIGURATION_BYTES) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    let parsed: unknown;

    try {
        parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(contents)) as unknown;
    } catch {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    if (
        !isRecord(parsed) ||
        !hasExactKeys(parsed, ['issuer', 'audience', 'keyId', 'privateKeyFile', 'verificationJwksFile']) ||
        typeof parsed.issuer !== 'string' ||
        typeof parsed.audience !== 'string' ||
        typeof parsed.keyId !== 'string' ||
        typeof parsed.privateKeyFile !== 'string' ||
        typeof parsed.verificationJwksFile !== 'string'
    ) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    return Object.freeze({
        issuer: parsed.issuer,
        audience: parsed.audience,
        keyId: parsed.keyId,
        privateKeyFile: parsed.privateKeyFile,
        verificationJwksFile: parsed.verificationJwksFile,
    });
};

interface RuntimeConfigurationFile {
    readonly issuer: string;
    readonly audience: string;
    readonly keyId: string;
    readonly privateKeyFile: string;
    readonly verificationJwksFile: string;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
    typeof value === 'object' && value !== null && !Array.isArray(value);

const hasExactKeys = (value: object, requiredKeys: readonly string[]): boolean => {
    const keys = Object.keys(value);
    return keys.length === requiredKeys.length && requiredKeys.every(key => Object.hasOwn(value, key));
};
