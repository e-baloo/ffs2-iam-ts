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
import { IAM_KEYCLOAK_BOOTSTRAP_CALLBACK_URI } from './KeycloakBootstrapConfiguration';
import { readKeycloakHumanLoginConfiguration } from './KeycloakHumanLoginConfiguration';

const configuration = Object.freeze({
    IAM_KEYCLOAK_HUMAN_LOGIN_CONNECTION_ID: 'keycloak-human-login',
    IAM_KEYCLOAK_HUMAN_LOGIN_ISSUER: 'https://keycloak.example.test/realms/iam',
    IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_ID: 'synthetic-human-client',
    IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_SECRET: 'synthetic-human-client-secret',
    IAM_KEYCLOAK_HUMAN_LOGIN_AUTHORIZATION_ENDPOINT: 'https://keycloak.example.test/realms/iam/protocol/openid-connect/auth',
    IAM_KEYCLOAK_HUMAN_LOGIN_TOKEN_ENDPOINT: 'https://keycloak.example.test/realms/iam/protocol/openid-connect/token',
    IAM_KEYCLOAK_HUMAN_LOGIN_JWKS_URI: 'https://keycloak.example.test/realms/iam/protocol/openid-connect/certs',
    IAM_KEYCLOAK_HUMAN_LOGIN_REDIRECT_URI: 'https://iam.example.test/auth/oidc/human/callback',
    IAM_KEYCLOAK_HUMAN_LOGIN_CLOCK_UNCERTAINTY_MS: '1000',
});

describe('readKeycloakHumanLoginConfiguration', () => {
    it('keeps ordinary login disabled without configuration and loads its dedicated client settings', () => {
        expect(readKeycloakHumanLoginConfiguration({})).toBeUndefined();
        expect(readKeycloakHumanLoginConfiguration(configuration)).toEqual({
            connectionId: 'keycloak-human-login',
            issuer: 'https://keycloak.example.test/realms/iam',
            clientId: 'synthetic-human-client',
            clientSecret: 'synthetic-human-client-secret',
            authorizationEndpoint: 'https://keycloak.example.test/realms/iam/protocol/openid-connect/auth',
            tokenEndpoint: 'https://keycloak.example.test/realms/iam/protocol/openid-connect/token',
            jwksUri: 'https://keycloak.example.test/realms/iam/protocol/openid-connect/certs',
            redirectUri: 'https://iam.example.test/auth/oidc/human/callback',
            allowInsecureLocalhost: false,
            clockUncertaintyMs: 1_000,
        });
    });

    it('rejects partial, unsafe, or bootstrap-reusing configuration without reflecting values', () => {
        const sensitiveSecret = 'synthetic-sensitive-human-client-secret';

        expect(() =>
            readKeycloakHumanLoginConfiguration({
                IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_SECRET: sensitiveSecret,
            })
        ).toThrow('The ordinary Keycloak human-login configuration is invalid.');

        for (const overrides of [
            { IAM_KEYCLOAK_HUMAN_LOGIN_CLOCK_UNCERTAINTY_MS: '60001' },
            { IAM_KEYCLOAK_HUMAN_LOGIN_ALLOW_INSECURE_LOCALHOST: 'yes' },
            { IAM_KEYCLOAK_HUMAN_LOGIN_REDIRECT_URI: IAM_KEYCLOAK_BOOTSTRAP_CALLBACK_URI },
            { IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_ID: 'bootstrap-client' },
            { IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_SECRET: 'bootstrap-secret' },
            { IAM_KEYCLOAK_HUMAN_LOGIN_CONNECTION_ID: 'bootstrap-connection' },
        ]) {
            expect(() =>
                readKeycloakHumanLoginConfiguration({
                    ...configuration,
                    ...overrides,
                    ...(overrides.IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_ID === 'bootstrap-client'
                        ? { IAM_KEYCLOAK_CLIENT_ID: 'bootstrap-client' }
                        : {}),
                    ...(overrides.IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_SECRET === 'bootstrap-secret'
                        ? { IAM_KEYCLOAK_CLIENT_SECRET: 'bootstrap-secret' }
                        : {}),
                    ...(overrides.IAM_KEYCLOAK_HUMAN_LOGIN_CONNECTION_ID === 'bootstrap-connection'
                        ? { IAM_KEYCLOAK_CONNECTION_ID: 'bootstrap-connection' }
                        : {}),
                })
            ).toThrow('The ordinary Keycloak human-login configuration is invalid.');
        }

        try {
            readKeycloakHumanLoginConfiguration({ IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_SECRET: sensitiveSecret });
        } catch (error) {
            expect(String(error)).not.toContain(sensitiveSecret);
        }
    });

    it('allows explicit insecure transport only for non-production loopback configuration', () => {
        expect(
            readKeycloakHumanLoginConfiguration({
                ...configuration,
                IAM_KEYCLOAK_HUMAN_LOGIN_ISSUER: 'http://localhost:19401/oidc',
                IAM_KEYCLOAK_HUMAN_LOGIN_AUTHORIZATION_ENDPOINT: 'http://localhost:19401/oidc/auth',
                IAM_KEYCLOAK_HUMAN_LOGIN_TOKEN_ENDPOINT: 'http://localhost:19401/oidc/token',
                IAM_KEYCLOAK_HUMAN_LOGIN_JWKS_URI: 'http://localhost:19401/oidc/jwks',
                IAM_KEYCLOAK_HUMAN_LOGIN_ALLOW_INSECURE_LOCALHOST: 'true',
            })
        ).toMatchObject({ allowInsecureLocalhost: true });

        expect(() =>
            readKeycloakHumanLoginConfiguration({
                ...configuration,
                NODE_ENV: 'production',
                IAM_KEYCLOAK_HUMAN_LOGIN_ALLOW_INSECURE_LOCALHOST: 'true',
            })
        ).toThrow('The ordinary Keycloak human-login configuration is invalid.');
    });
});
