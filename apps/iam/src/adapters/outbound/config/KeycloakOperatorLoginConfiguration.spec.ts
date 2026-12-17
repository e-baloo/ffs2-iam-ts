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
import {
    assertOperatorLoginRedirectMatchesHttpConfiguration,
    IAM_OPERATOR_LOGIN_CALLBACK_PATH,
    readKeycloakOperatorLoginConfiguration,
} from './KeycloakOperatorLoginConfiguration';

const OPERATOR_CALLBACK = `https://iam.example.test${IAM_OPERATOR_LOGIN_CALLBACK_PATH}`;
const configuration = Object.freeze({
    IAM_KEYCLOAK_OPERATOR_LOGIN_CONNECTION_ID: 'keycloak-operator-login',
    IAM_KEYCLOAK_OPERATOR_LOGIN_ISSUER: 'https://keycloak.example.test/realms/operators',
    IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_ID: 'synthetic-operator-client',
    IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_SECRET: 'synthetic-operator-client-secret',
    IAM_KEYCLOAK_OPERATOR_LOGIN_AUTHORIZATION_ENDPOINT: 'https://keycloak.example.test/realms/operators/protocol/openid-connect/auth',
    IAM_KEYCLOAK_OPERATOR_LOGIN_TOKEN_ENDPOINT: 'https://keycloak.example.test/realms/operators/protocol/openid-connect/token',
    IAM_KEYCLOAK_OPERATOR_LOGIN_JWKS_URI: 'https://keycloak.example.test/realms/operators/protocol/openid-connect/certs',
    IAM_KEYCLOAK_OPERATOR_LOGIN_REDIRECT_URI: OPERATOR_CALLBACK,
    IAM_KEYCLOAK_OPERATOR_LOGIN_SIGNED_IN_PATH: '/operator-console',
});
const INVALID = 'The Keycloak operator-login configuration is invalid.';

describe('readKeycloakOperatorLoginConfiguration', () => {
    it('stays disabled without configuration and loads its dedicated client settings', () => {
        expect(readKeycloakOperatorLoginConfiguration({})).toBeUndefined();
        expect(readKeycloakOperatorLoginConfiguration(configuration)).toEqual({
            connectionId: 'keycloak-operator-login',
            issuer: 'https://keycloak.example.test/realms/operators',
            clientId: 'synthetic-operator-client',
            clientSecret: 'synthetic-operator-client-secret',
            authorizationEndpoint: 'https://keycloak.example.test/realms/operators/protocol/openid-connect/auth',
            tokenEndpoint: 'https://keycloak.example.test/realms/operators/protocol/openid-connect/token',
            jwksUri: 'https://keycloak.example.test/realms/operators/protocol/openid-connect/certs',
            redirectUri: OPERATOR_CALLBACK,
            signedInPath: '/operator-console',
            allowInsecureLocalhost: false,
        });
    });

    it('rejects partial, malformed and production-insecure configuration without reflecting values', () => {
        const secret = 'synthetic-sensitive-operator-secret';

        expect(() => readKeycloakOperatorLoginConfiguration({ IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_SECRET: secret })).toThrow(INVALID);

        for (const overrides of [
            { IAM_KEYCLOAK_OPERATOR_LOGIN_ALLOW_INSECURE_LOCALHOST: 'yes' },
            { IAM_KEYCLOAK_OPERATOR_LOGIN_ALLOW_INSECURE_LOCALHOST: 'true', NODE_ENV: 'production' },
            { IAM_KEYCLOAK_OPERATOR_LOGIN_REDIRECT_URI: IAM_KEYCLOAK_BOOTSTRAP_CALLBACK_URI },
            { IAM_KEYCLOAK_OPERATOR_LOGIN_SIGNED_IN_PATH: '/a/../b' },
            { IAM_KEYCLOAK_OPERATOR_LOGIN_SIGNED_IN_PATH: 'relative' },
            { IAM_KEYCLOAK_OPERATOR_LOGIN_CONNECTION_ID: ' padded' },
            { IAM_KEYCLOAK_OPERATOR_LOGIN_CONNECTION_ID: 'x'.repeat(129) },
            { IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_ID: '' },
        ]) {
            try {
                readKeycloakOperatorLoginConfiguration({ ...configuration, ...overrides });
                throw new Error('accepted');
            } catch (error) {
                expect(String(error)).toBe(`Error: ${INVALID}`);
                expect(String(error)).not.toContain(secret);
            }
        }
    });

    it.each([
        ['IAM_KEYCLOAK_HUMAN_LOGIN_CONNECTION_ID', 'IAM_KEYCLOAK_OPERATOR_LOGIN_CONNECTION_ID', 'keycloak-operator-login'],
        ['IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_ID', 'IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_ID', 'synthetic-operator-client'],
        ['IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_SECRET', 'IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_SECRET', 'synthetic-operator-client-secret'],
        ['IAM_KEYCLOAK_HUMAN_LOGIN_REDIRECT_URI', 'IAM_KEYCLOAK_OPERATOR_LOGIN_REDIRECT_URI', OPERATOR_CALLBACK],
        ['IAM_KEYCLOAK_CONNECTION_ID', 'IAM_KEYCLOAK_OPERATOR_LOGIN_CONNECTION_ID', 'keycloak-operator-login'],
        ['IAM_KEYCLOAK_CLIENT_ID', 'IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_ID', 'synthetic-operator-client'],
        ['IAM_KEYCLOAK_CLIENT_SECRET', 'IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_SECRET', 'synthetic-operator-client-secret'],
        ['IAM_KEYCLOAK_REDIRECT_URI', 'IAM_KEYCLOAK_OPERATOR_LOGIN_REDIRECT_URI', OPERATOR_CALLBACK],
    ])('refuses to reuse %s of another flow', (otherKey, _ownKey, value) => {
        expect(() => readKeycloakOperatorLoginConfiguration({ ...configuration, [otherKey]: value })).toThrow(INVALID);
    });

    it('accepts the explicit loopback development switch outside production', () => {
        expect(
            readKeycloakOperatorLoginConfiguration({ ...configuration, IAM_KEYCLOAK_OPERATOR_LOGIN_ALLOW_INSECURE_LOCALHOST: 'true' })
                ?.allowInsecureLocalhost
        ).toBe(true);
    });
});

describe('assertOperatorLoginRedirectMatchesHttpConfiguration', () => {
    const http = { publicOrigin: 'https://iam.example.test', selectionPath: '/select', signedInPath: '/' };

    it('accepts only the fixed callback path on the public origin', () => {
        expect(() => assertOperatorLoginRedirectMatchesHttpConfiguration(http, OPERATOR_CALLBACK)).not.toThrow();

        for (const redirect of [
            'https://other.example.test/operator/auth/login/callback',
            'https://iam.example.test/auth/login/callback',
            `${OPERATOR_CALLBACK}?x=1`,
            `${OPERATOR_CALLBACK}#f`,
            'https://user:pw@iam.example.test/operator/auth/login/callback',
            'not a url',
        ]) {
            expect(() => assertOperatorLoginRedirectMatchesHttpConfiguration(http, redirect)).toThrow(INVALID);
        }
    });
});
