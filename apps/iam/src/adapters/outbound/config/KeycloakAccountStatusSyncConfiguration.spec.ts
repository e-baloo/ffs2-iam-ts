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
import { readKeycloakAccountStatusSyncConfiguration } from './KeycloakAccountStatusSyncConfiguration';

const VALID = {
    IAM_KEYCLOAK_STATUS_ISSUER: 'https://idp.example/auth/realms/ffs2',
    IAM_KEYCLOAK_STATUS_CLIENT_ID: 'iam-status-reader',
    IAM_KEYCLOAK_STATUS_CLIENT_SECRET: 'not-a-real-secret',
} as const;

describe('readKeycloakAccountStatusSyncConfiguration', () => {
    it('is disabled when nothing is configured', () => {
        expect(readKeycloakAccountStatusSyncConfiguration({})).toBeUndefined();
    });

    it('derives the token and Admin endpoints from the realm issuer, with defaults', () => {
        expect(readKeycloakAccountStatusSyncConfiguration(VALID)).toEqual({
            issuer: 'https://idp.example/auth/realms/ffs2',
            tokenEndpoint: 'https://idp.example/auth/realms/ffs2/protocol/openid-connect/token',
            adminUsersEndpoint: 'https://idp.example/auth/admin/realms/ffs2/users',
            clientId: 'iam-status-reader',
            clientSecret: 'not-a-real-secret',
            allowInsecureLocalhost: false,
            intervalSeconds: 60,
            maxSuspensionsPerCycle: 20,
        });
    });

    it('accepts bounded overrides and the explicit loopback development switch', () => {
        expect(
            readKeycloakAccountStatusSyncConfiguration({
                ...VALID,
                IAM_KEYCLOAK_STATUS_ISSUER: 'http://localhost:18081/realms/ffs2',
                IAM_KEYCLOAK_STATUS_ALLOW_INSECURE_LOCALHOST: 'true',
                IAM_KEYCLOAK_STATUS_SYNC_INTERVAL_SECONDS: '15',
                IAM_KEYCLOAK_STATUS_SYNC_MAX_SUSPENSIONS_PER_CYCLE: '1',
            })
        ).toMatchObject({ allowInsecureLocalhost: true, intervalSeconds: 15, maxSuspensionsPerCycle: 1 });
    });

    it.each([
        ['a partial configuration', { IAM_KEYCLOAK_STATUS_ISSUER: VALID.IAM_KEYCLOAK_STATUS_ISSUER }],
        ['only optional keys', { IAM_KEYCLOAK_STATUS_SYNC_INTERVAL_SECONDS: '60' }],
        ['an empty secret', { ...VALID, IAM_KEYCLOAK_STATUS_CLIENT_SECRET: '' }],
        ['a non-realm issuer', { ...VALID, IAM_KEYCLOAK_STATUS_ISSUER: 'https://idp.example/ffs2' }],
        ['an issuer with a trailing slash', { ...VALID, IAM_KEYCLOAK_STATUS_ISSUER: 'https://idp.example/realms/ffs2/' }],
        ['an issuer with a query', { ...VALID, IAM_KEYCLOAK_STATUS_ISSUER: 'https://idp.example/realms/ffs2?x=1' }],
        ['plain http', { ...VALID, IAM_KEYCLOAK_STATUS_ISSUER: 'http://idp.example/realms/ffs2' }],
        ['plain http on a non-loopback host even if allowed', { ...VALID, IAM_KEYCLOAK_STATUS_ISSUER: 'http://idp.example/realms/ffs2', IAM_KEYCLOAK_STATUS_ALLOW_INSECURE_LOCALHOST: 'true' }],
        ['the insecure switch in production', { ...VALID, IAM_KEYCLOAK_STATUS_ISSUER: 'http://localhost:18081/realms/ffs2', IAM_KEYCLOAK_STATUS_ALLOW_INSECURE_LOCALHOST: 'true', NODE_ENV: 'production' }],
        ['a malformed insecure switch', { ...VALID, IAM_KEYCLOAK_STATUS_ALLOW_INSECURE_LOCALHOST: 'yes' }],
        ['an interval below 15 s', { ...VALID, IAM_KEYCLOAK_STATUS_SYNC_INTERVAL_SECONDS: '14' }],
        ['an interval above 240 s', { ...VALID, IAM_KEYCLOAK_STATUS_SYNC_INTERVAL_SECONDS: '241' }],
        ['a non-integer interval', { ...VALID, IAM_KEYCLOAK_STATUS_SYNC_INTERVAL_SECONDS: '60.5' }],
        ['a zero cap', { ...VALID, IAM_KEYCLOAK_STATUS_SYNC_MAX_SUSPENSIONS_PER_CYCLE: '0' }],
        ['a cap above 1000', { ...VALID, IAM_KEYCLOAK_STATUS_SYNC_MAX_SUSPENSIONS_PER_CYCLE: '1001' }],
    ])('rejects %s without echoing any value', (_name, environment) => {
        expect(() => readKeycloakAccountStatusSyncConfiguration(environment)).toThrow(
            'The Keycloak account status synchronization configuration is invalid.'
        );
    });
});
