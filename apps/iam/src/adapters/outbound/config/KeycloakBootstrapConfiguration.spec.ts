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
    IAM_KEYCLOAK_BOOTSTRAP_CALLBACK_URI,
    readKeycloakBootstrapConfiguration,
} from './KeycloakBootstrapConfiguration';

const environment = Object.freeze({
    IAM_KEYCLOAK_CONNECTION_ID: 'keycloak-local',
    IAM_KEYCLOAK_ISSUER: 'http://localhost:19401/oidc',
    IAM_KEYCLOAK_CLIENT_ID: 'synthetic-local-client',
    IAM_KEYCLOAK_CLIENT_SECRET: 'synthetic-only-secret',
    IAM_KEYCLOAK_BOOTSTRAP_SUBJECT: 'synthetic-approved-subject',
    IAM_KEYCLOAK_AUTHORIZATION_ENDPOINT: 'http://localhost:19401/oidc/auth',
    IAM_KEYCLOAK_TOKEN_ENDPOINT: 'http://localhost:19401/oidc/token',
    IAM_KEYCLOAK_JWKS_URI: 'http://localhost:19401/oidc/jwks',
    IAM_KEYCLOAK_REDIRECT_URI: IAM_KEYCLOAK_BOOTSTRAP_CALLBACK_URI,
    IAM_KEYCLOAK_CLOCK_UNCERTAINTY_MS: '1000',
    IAM_KEYCLOAK_ALLOW_INSECURE_LOCALHOST: 'true',
});

describe('readKeycloakBootstrapConfiguration', () => {
    it('keeps the bootstrap integration disabled when no OIDC configuration is provided', () => {
        expect(readKeycloakBootstrapConfiguration({})).toBeUndefined();
    });

    it('accepts a complete loopback-only development configuration with explicit insecure transport opt-in', () => {
        expect(readKeycloakBootstrapConfiguration(environment)).toEqual({
            connectionId: 'keycloak-local',
            issuer: 'http://localhost:19401/oidc',
            clientId: 'synthetic-local-client',
            clientSecret: 'synthetic-only-secret',
            expectedSubject: 'synthetic-approved-subject',
            authorizationEndpoint: 'http://localhost:19401/oidc/auth',
            tokenEndpoint: 'http://localhost:19401/oidc/token',
            jwksUri: 'http://localhost:19401/oidc/jwks',
            redirectUri: IAM_KEYCLOAK_BOOTSTRAP_CALLBACK_URI,
            allowInsecureLocalhost: true,
            clockUncertaintyMs: 1_000,
        });
    });

    it('fails closed on partial configuration without reflecting configured values', () => {
        expect(() =>
            readKeycloakBootstrapConfiguration({ IAM_KEYCLOAK_CLIENT_SECRET: 'synthetic-sensitive-value' })
        ).toThrow('The local Keycloak bootstrap configuration is incomplete.');

        try {
            readKeycloakBootstrapConfiguration({ IAM_KEYCLOAK_CLIENT_SECRET: 'synthetic-sensitive-value' });
        } catch (error) {
            expect(String(error)).not.toContain('synthetic-sensitive-value');
        }
    });

    it('requires the approved callback, valid clock uncertainty and an explicit boolean transport setting', () => {
        expect(() =>
            readKeycloakBootstrapConfiguration({ ...environment, IAM_KEYCLOAK_REDIRECT_URI: 'https://other.test/callback' })
        ).toThrow('The local Keycloak callback must match the approved fixed URI.');
        expect(() =>
            readKeycloakBootstrapConfiguration({ ...environment, IAM_KEYCLOAK_CLOCK_UNCERTAINTY_MS: '60001' })
        ).toThrow('The local Keycloak clock uncertainty setting is invalid.');
        expect(() =>
            readKeycloakBootstrapConfiguration({ ...environment, IAM_KEYCLOAK_ALLOW_INSECURE_LOCALHOST: 'yes' })
        ).toThrow('The local Keycloak transport setting is invalid.');

        expect(() =>
            readKeycloakBootstrapConfiguration({ ...environment, NODE_ENV: 'production' })
        ).toThrow('The local Keycloak bootstrap flow cannot be enabled in production.');
    });
});
