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
import { IAM_KEYCLOAK_BOOTSTRAP_CALLBACK_URI } from './KeycloakBootstrapConfiguration';

const KeycloakHumanLoginConfigurationSchema = z
    .strictObject({
        connectionId: z.string(),
        issuer: z.string(),
        clientId: z.string(),
        clientSecret: z.string(),
        authorizationEndpoint: z.string(),
        tokenEndpoint: z.string(),
        jwksUri: z.string(),
        redirectUri: z.string(),
        allowInsecureLocalhost: z.boolean(),
        clockUncertaintyMs: z.number().int().safe().nonnegative().max(60_000),
    })
    .readonly();

export type KeycloakHumanLoginConfiguration = z.infer<typeof KeycloakHumanLoginConfigurationSchema>;

const REQUIRED_KEYS = Object.freeze([
    'IAM_KEYCLOAK_HUMAN_LOGIN_CONNECTION_ID',
    'IAM_KEYCLOAK_HUMAN_LOGIN_ISSUER',
    'IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_ID',
    'IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_SECRET',
    'IAM_KEYCLOAK_HUMAN_LOGIN_AUTHORIZATION_ENDPOINT',
    'IAM_KEYCLOAK_HUMAN_LOGIN_TOKEN_ENDPOINT',
    'IAM_KEYCLOAK_HUMAN_LOGIN_JWKS_URI',
    'IAM_KEYCLOAK_HUMAN_LOGIN_REDIRECT_URI',
    'IAM_KEYCLOAK_HUMAN_LOGIN_CLOCK_UNCERTAINTY_MS',
] as const);

const INVALID_CONFIGURATION_MESSAGE = 'The ordinary Keycloak human-login configuration is invalid.';

/** Reads the dedicated ordinary-login confidential-client settings, separate from operator bootstrap. */
export const readKeycloakHumanLoginConfiguration = (
    environment: NodeJS.ProcessEnv = process.env
): KeycloakHumanLoginConfiguration | undefined => {
    const allowInsecureValue = environment.IAM_KEYCLOAK_HUMAN_LOGIN_ALLOW_INSECURE_LOCALHOST;
    const hasAnyRequiredValue = REQUIRED_KEYS.some(key => environment[key] !== undefined);

    if (!hasAnyRequiredValue && allowInsecureValue === undefined) {
        return undefined;
    }

    if (allowInsecureValue !== undefined && allowInsecureValue !== 'true' && allowInsecureValue !== 'false') {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    if (environment.NODE_ENV === 'production' && allowInsecureValue === 'true') {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const values = Object.fromEntries(REQUIRED_KEYS.map(key => [key, environment[key]])) as Record<
        (typeof REQUIRED_KEYS)[number],
        string | undefined
    >;

    if (REQUIRED_KEYS.some(key => typeof values[key] !== 'string' || values[key]?.length === 0)) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const connectionId = values.IAM_KEYCLOAK_HUMAN_LOGIN_CONNECTION_ID as string;
    const clientId = values.IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_ID as string;
    const clientSecret = values.IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_SECRET as string;
    const redirectUri = values.IAM_KEYCLOAK_HUMAN_LOGIN_REDIRECT_URI as string;

    if (
        connectionId !== connectionId.trim() ||
        connectionId.length > 128 ||
        (environment.IAM_KEYCLOAK_CONNECTION_ID !== undefined &&
            connectionId === environment.IAM_KEYCLOAK_CONNECTION_ID) ||
        clientId !== clientId.trim() ||
        clientId.length > 256 ||
        (environment.IAM_KEYCLOAK_CLIENT_SECRET !== undefined &&
            clientSecret === environment.IAM_KEYCLOAK_CLIENT_SECRET) ||
        redirectUri !== redirectUri.trim() ||
        redirectUri === IAM_KEYCLOAK_BOOTSTRAP_CALLBACK_URI ||
        (environment.IAM_KEYCLOAK_CLIENT_ID !== undefined && clientId === environment.IAM_KEYCLOAK_CLIENT_ID) ||
        (environment.IAM_KEYCLOAK_REDIRECT_URI !== undefined && redirectUri === environment.IAM_KEYCLOAK_REDIRECT_URI)
    ) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const clockUncertaintyRaw = values.IAM_KEYCLOAK_HUMAN_LOGIN_CLOCK_UNCERTAINTY_MS;

    if (!/^\d{1,5}$/.test(clockUncertaintyRaw ?? '')) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const clockUncertaintyMs = Number(clockUncertaintyRaw);

    if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs > 60_000) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const configuration = KeycloakHumanLoginConfigurationSchema.safeParse({
        connectionId,
        issuer: values.IAM_KEYCLOAK_HUMAN_LOGIN_ISSUER as string,
        clientId,
        clientSecret,
        authorizationEndpoint: values.IAM_KEYCLOAK_HUMAN_LOGIN_AUTHORIZATION_ENDPOINT as string,
        tokenEndpoint: values.IAM_KEYCLOAK_HUMAN_LOGIN_TOKEN_ENDPOINT as string,
        jwksUri: values.IAM_KEYCLOAK_HUMAN_LOGIN_JWKS_URI as string,
        redirectUri,
        allowInsecureLocalhost: allowInsecureValue === 'true',
        clockUncertaintyMs,
    });

    if (!configuration.success) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    return configuration.data;
};
