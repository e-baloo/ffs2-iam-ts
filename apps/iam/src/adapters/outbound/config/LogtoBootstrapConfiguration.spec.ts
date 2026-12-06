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
    IAM_LOGTO_BOOTSTRAP_CALLBACK_URI,
    readLogtoBootstrapConfiguration,
} from './LogtoBootstrapConfiguration';

const environment = Object.freeze({
    IAM_LOGTO_CONNECTION_ID: 'logto-local',
    IAM_LOGTO_ISSUER: 'http://localhost:19401/oidc',
    IAM_LOGTO_CLIENT_ID: 'synthetic-local-client',
    IAM_LOGTO_CLIENT_SECRET: 'synthetic-only-secret',
    IAM_LOGTO_BOOTSTRAP_SUBJECT: 'synthetic-approved-subject',
    IAM_LOGTO_AUTHORIZATION_ENDPOINT: 'http://localhost:19401/oidc/auth',
    IAM_LOGTO_TOKEN_ENDPOINT: 'http://localhost:19401/oidc/token',
    IAM_LOGTO_JWKS_URI: 'http://localhost:19401/oidc/jwks',
    IAM_LOGTO_REDIRECT_URI: IAM_LOGTO_BOOTSTRAP_CALLBACK_URI,
    IAM_LOGTO_CLOCK_UNCERTAINTY_MS: '1000',
    IAM_LOGTO_ALLOW_INSECURE_LOCALHOST: 'true',
});

describe('readLogtoBootstrapConfiguration', () => {
    it('keeps the bootstrap integration disabled when no OIDC configuration is provided', () => {
        expect(readLogtoBootstrapConfiguration({})).toBeUndefined();
    });

    it('accepts a complete loopback-only development configuration with explicit insecure transport opt-in', () => {
        expect(readLogtoBootstrapConfiguration(environment)).toEqual({
            connectionId: 'logto-local',
            issuer: 'http://localhost:19401/oidc',
            clientId: 'synthetic-local-client',
            clientSecret: 'synthetic-only-secret',
            expectedSubject: 'synthetic-approved-subject',
            authorizationEndpoint: 'http://localhost:19401/oidc/auth',
            tokenEndpoint: 'http://localhost:19401/oidc/token',
            jwksUri: 'http://localhost:19401/oidc/jwks',
            redirectUri: IAM_LOGTO_BOOTSTRAP_CALLBACK_URI,
            allowInsecureLocalhost: true,
            clockUncertaintyMs: 1_000,
        });
    });

    it('fails closed on partial configuration without reflecting configured values', () => {
        expect(() =>
            readLogtoBootstrapConfiguration({ IAM_LOGTO_CLIENT_SECRET: 'synthetic-sensitive-value' })
        ).toThrow('The local Logto bootstrap configuration is incomplete.');

        try {
            readLogtoBootstrapConfiguration({ IAM_LOGTO_CLIENT_SECRET: 'synthetic-sensitive-value' });
        } catch (error) {
            expect(String(error)).not.toContain('synthetic-sensitive-value');
        }
    });

    it('requires the approved callback, valid clock uncertainty and an explicit boolean transport setting', () => {
        expect(() =>
            readLogtoBootstrapConfiguration({ ...environment, IAM_LOGTO_REDIRECT_URI: 'https://other.test/callback' })
        ).toThrow('The local Logto callback must match the approved fixed URI.');
        expect(() =>
            readLogtoBootstrapConfiguration({ ...environment, IAM_LOGTO_CLOCK_UNCERTAINTY_MS: '60001' })
        ).toThrow('The local Logto clock uncertainty setting is invalid.');
        expect(() =>
            readLogtoBootstrapConfiguration({ ...environment, IAM_LOGTO_ALLOW_INSECURE_LOCALHOST: 'yes' })
        ).toThrow('The local Logto transport setting is invalid.');

        expect(() =>
            readLogtoBootstrapConfiguration({ ...environment, NODE_ENV: 'production' })
        ).toThrow('The local Logto bootstrap flow cannot be enabled in production.');
    });
});
