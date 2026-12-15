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

import { describe, expect, it } from 'vitest';
import {
    readKeycloakMachineClientCredentialsConfiguration,
    type KeycloakMachineClientCredentialsConfiguration,
} from './KeycloakMachineClientCredentialsConfiguration';

const configurationEnvironment = (): NodeJS.ProcessEnv => ({
    IAM_KEYCLOAK_MACHINE_ISSUER: 'http://localhost:18081/realms/iam-passkey-test',
    IAM_KEYCLOAK_MACHINE_TOKEN_ENDPOINT:
        'http://localhost:18081/realms/iam-passkey-test/protocol/openid-connect/token',
    IAM_KEYCLOAK_MACHINE_JWKS_URI: 'http://localhost:18081/realms/iam-passkey-test/protocol/openid-connect/certs',
    IAM_KEYCLOAK_MACHINE_ALLOW_INSECURE_LOCALHOST: 'true',
    NODE_ENV: 'test',
});

const expectInvalid = (environment: NodeJS.ProcessEnv): void => {
    expect(() => readKeycloakMachineClientCredentialsConfiguration(environment)).toThrow(
        'The Keycloak machine-client credential configuration is invalid.'
    );
};

describe('readKeycloakMachineClientCredentialsConfiguration', () => {
    it('returns undefined when the provider profile is absent', () => {
        expect(readKeycloakMachineClientCredentialsConfiguration({})).toBeUndefined();
    });

    it('accepts a complete loopback-only development profile', () => {
        expect(readKeycloakMachineClientCredentialsConfiguration(configurationEnvironment())).toEqual({
            issuer: 'http://localhost:18081/realms/iam-passkey-test',
            tokenEndpoint: 'http://localhost:18081/realms/iam-passkey-test/protocol/openid-connect/token',
            jwksUri: 'http://localhost:18081/realms/iam-passkey-test/protocol/openid-connect/certs',
            allowInsecureLocalhost: true,
        } satisfies KeycloakMachineClientCredentialsConfiguration);
    });

    it('requires the complete provider configuration when any field is supplied', () => {
        expectInvalid({ IAM_KEYCLOAK_MACHINE_ISSUER: 'https://keycloak.example.test/realms/machines' });
        expectInvalid({ IAM_KEYCLOAK_MACHINE_ALLOW_INSECURE_LOCALHOST: 'false' });
    });

    it.each([
        ['non-loopback HTTP', { IAM_KEYCLOAK_MACHINE_ISSUER: 'http://keycloak.example.test/realm' }],
        ['insecure production loopback', { NODE_ENV: 'production' }],
        ['invalid insecure flag', { IAM_KEYCLOAK_MACHINE_ALLOW_INSECURE_LOCALHOST: 'yes' }],
        ['endpoint on another origin', {
            IAM_KEYCLOAK_MACHINE_TOKEN_ENDPOINT: 'https://other.example.test/token',
        }],
        ['issuer with query', { IAM_KEYCLOAK_MACHINE_ISSUER: 'http://localhost:18081/realm?redirect=1' }],
        ['URL credentials', { IAM_KEYCLOAK_MACHINE_JWKS_URI: 'https://user:pass@keycloak.example.test/certs' }],
        ['non-canonical issuer', { IAM_KEYCLOAK_MACHINE_ISSUER: 'http://localhost:18081/realm/' }],
    ])('rejects %s', (_caseName, overrides) => {
        expectInvalid({ ...configurationEnvironment(), ...overrides });
    });
});
