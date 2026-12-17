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

import { z } from 'zod';
import { areTrustedCanonicalProviderUrls } from './KeycloakMachineClientCredentialsConfiguration';

const MIN_INTERVAL_SECONDS = 15;
const MAX_INTERVAL_SECONDS = 240;

const KeycloakAccountStatusSyncConfigurationSchema = z
    .strictObject({
        issuer: z.string(),
        /** `{base}/admin/realms/{realm}/users`; the provider subject is appended as one encoded path segment. */
        adminUsersEndpoint: z.string(),
        tokenEndpoint: z.string(),
        clientId: z.string().min(1).max(256),
        clientSecret: z.string().min(1).max(1_024),
        /** Explicitly enabled only for an isolated loopback development provider. */
        allowInsecureLocalhost: z.boolean(),
        intervalSeconds: z.number().int().min(MIN_INTERVAL_SECONDS).max(MAX_INTERVAL_SECONDS),
        maxSuspensionsPerCycle: z.number().int().min(1).max(1_000),
    })
    .readonly();

export type KeycloakAccountStatusSyncConfiguration = z.infer<typeof KeycloakAccountStatusSyncConfigurationSchema>;

export const DEFAULT_ACCOUNT_STATUS_SYNC_INTERVAL_SECONDS = 60;
export const DEFAULT_ACCOUNT_STATUS_SYNC_MAX_SUSPENSIONS_PER_CYCLE = 20;

const REQUIRED_KEYS = Object.freeze([
    'IAM_KEYCLOAK_STATUS_ISSUER',
    'IAM_KEYCLOAK_STATUS_CLIENT_ID',
    'IAM_KEYCLOAK_STATUS_CLIENT_SECRET',
] as const);

const OPTIONAL_KEYS = Object.freeze([
    'IAM_KEYCLOAK_STATUS_ALLOW_INSECURE_LOCALHOST',
    'IAM_KEYCLOAK_STATUS_SYNC_INTERVAL_SECONDS',
    'IAM_KEYCLOAK_STATUS_SYNC_MAX_SUSPENSIONS_PER_CYCLE',
] as const);

const INVALID_CONFIGURATION_MESSAGE = 'The Keycloak account status synchronization configuration is invalid.';

/**
 * Reads the all-or-nothing, secret-bearing configuration of the dedicated read-only Keycloak reader. Absent
 * configuration disables the feature (`undefined`); a partial or malformed one fails startup without echoing a
 * value. The token and Admin endpoints are derived from the realm issuer so they cannot point elsewhere.
 */
export const readKeycloakAccountStatusSyncConfiguration = (
    environment: NodeJS.ProcessEnv = process.env
): KeycloakAccountStatusSyncConfiguration | undefined => {
    if ([...REQUIRED_KEYS, ...OPTIONAL_KEYS].every(key => environment[key] === undefined)) {
        return undefined;
    }

    const allowInsecureValue = environment.IAM_KEYCLOAK_STATUS_ALLOW_INSECURE_LOCALHOST;

    if (
        (allowInsecureValue !== undefined && allowInsecureValue !== 'true' && allowInsecureValue !== 'false') ||
        (environment.NODE_ENV === 'production' && allowInsecureValue === 'true') ||
        REQUIRED_KEYS.some(key => typeof environment[key] !== 'string' || environment[key]?.length === 0)
    ) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const issuer = environment.IAM_KEYCLOAK_STATUS_ISSUER as string;
    const realmMatch = /^(https?:\/\/[^?#]+)\/realms\/([^/?#]+)$/.exec(issuer);

    if (realmMatch === null) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const [, base, realm] = realmMatch as unknown as [string, string, string];
    const tokenEndpoint = `${issuer}/protocol/openid-connect/token`;
    const adminUsersEndpoint = `${base}/admin/realms/${realm}/users`;
    const allowInsecureLocalhost = allowInsecureValue === 'true';

    if (!areTrustedCanonicalProviderUrls(issuer, tokenEndpoint, adminUsersEndpoint, allowInsecureLocalhost)) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const configuration = KeycloakAccountStatusSyncConfigurationSchema.safeParse({
        issuer,
        adminUsersEndpoint,
        tokenEndpoint,
        clientId: environment.IAM_KEYCLOAK_STATUS_CLIENT_ID,
        clientSecret: environment.IAM_KEYCLOAK_STATUS_CLIENT_SECRET,
        allowInsecureLocalhost,
        intervalSeconds: readInteger(
            environment.IAM_KEYCLOAK_STATUS_SYNC_INTERVAL_SECONDS,
            DEFAULT_ACCOUNT_STATUS_SYNC_INTERVAL_SECONDS
        ),
        maxSuspensionsPerCycle: readInteger(
            environment.IAM_KEYCLOAK_STATUS_SYNC_MAX_SUSPENSIONS_PER_CYCLE,
            DEFAULT_ACCOUNT_STATUS_SYNC_MAX_SUSPENSIONS_PER_CYCLE
        ),
    });

    if (!configuration.success) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    return configuration.data;
};

const readInteger = (value: string | undefined, fallback: number): number =>
    value === undefined ? fallback : /^[0-9]{1,6}$/.test(value) ? Number(value) : Number.NaN;
