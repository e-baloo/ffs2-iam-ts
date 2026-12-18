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
import { z } from 'zod';
import type { AccessTokenPublicKeySetPort } from '../../../application/ports/AccessTokenPublicKeySetPort';
import type { CustomerAccessTokenRuntimeConfigurationPort } from '../../../application/ports/CustomerAccessTokenRuntimeConfigurationPort';
import type { CustomerAccessTokenVerifierPort, CustomerAccessTokenPort } from '../../../application/ports/CustomerAccessTokenPort';
import type { MachineAccessTokenSignerPort, MachineAccessTokenVerifierPort } from '../../../application/ports/MachineAccessTokenPort';
import type { OperatorAccessTokenPort, OperatorAccessTokenVerifierPort } from '../../../application/ports/OperatorAccessTokenPort';
import { AtomicCustomerAccessTokenAdapter } from '../crypto/AtomicCustomerAccessTokenAdapter';
import type { CustomerAccessTokenRuntimeConfiguration } from '../crypto/CustomerAccessTokenRuntimeConfiguration';
import { readCustomerAccessTokenSigningConfiguration } from './CustomerAccessTokenSigningConfiguration';
import { readCustomerAccessTokenVerificationConfiguration } from './CustomerAccessTokenVerificationConfiguration';

const RUNTIME_CONFIGURATION_FILE = 'IAM_CUSTOMER_ACCESS_TOKEN_RUNTIME_CONFIGURATION_FILE';
const MAX_RUNTIME_CONFIGURATION_BYTES = 8 * 1024;
const INVALID_CONFIGURATION_MESSAGE = 'IAM customer access-token runtime configuration is invalid.';
const OPERATOR_AUDIENCE_KEY = 'IAM_OPERATOR_ACCESS_TOKEN_AUDIENCE';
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

    const operatorAudience = readOperatorAudience(effectiveEnvironment);

    return Object.freeze({ signing, verification, ...(operatorAudience === undefined ? {} : { operatorAudience }) });
};

const readOperatorAudience = (environment: NodeJS.ProcessEnv): string | undefined => {
    const audience = environment[OPERATOR_AUDIENCE_KEY];

    if (audience === undefined) {
        return undefined;
    }

    if (audience.length === 0 || audience.length > 256 || audience !== audience.trim() || /\s/.test(audience)) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    return audience;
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

/** Makes the public key set available only when a verification keyring is loaded. */
export const configuredPublicKeySet = (
    runtime: AtomicCustomerAccessTokenAdapter | null
): AccessTokenPublicKeySetPort | null => (runtime?.currentPublicKeySet() !== undefined ? runtime : null);

/** Makes the operator signer available only when the trusted shared key runtime has a signer and an operator audience. */
export const configuredOperatorSigner = (
    runtime: AtomicCustomerAccessTokenAdapter | null
): OperatorAccessTokenPort | null => (runtime?.hasOperatorSigner === true ? runtime : null);

/** Makes the operator verifier available only when the trusted local keyring is loaded with an operator audience. */
export const configuredOperatorVerifier = (
    runtime: AtomicCustomerAccessTokenAdapter | null
): OperatorAccessTokenVerifierPort | null => (runtime?.hasOperatorVerifier === true ? runtime : null);

/** Makes the machine signer available only when the trusted shared IAM key runtime has a signer. */
export const configuredMachineSigner = (
    runtime: AtomicCustomerAccessTokenAdapter | null
): MachineAccessTokenSignerPort | null => (runtime?.hasMachineSigner === true ? runtime : null);

/** Makes the machine verifier available only when the trusted local IAM keyring is loaded. */
export const configuredMachineVerifier = (
    runtime: AtomicCustomerAccessTokenAdapter | null
): MachineAccessTokenVerifierPort | null => (runtime?.hasMachineVerifier === true ? runtime : null);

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
        [...SIGNING_KEYS, ...VERIFICATION_KEYS, OPERATOR_AUDIENCE_KEY].some(key => environment[key] !== undefined)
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
        ...(configuration.operatorAudience === undefined
            ? {}
            : { [OPERATOR_AUDIENCE_KEY]: configuration.operatorAudience }),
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

    const configuration = RuntimeConfigurationFileSchema.safeParse(parsed);

    if (!configuration.success) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    return configuration.data;
};

const RuntimeConfigurationFileSchema = z.strictObject({
    issuer: z.string(),
    audience: z.string(),
    keyId: z.string(),
    privateKeyFile: z.string(),
    verificationJwksFile: z.string(),
    operatorAudience: z.string().optional(),
}).readonly();

type RuntimeConfigurationFile = z.infer<typeof RuntimeConfigurationFileSchema>;
