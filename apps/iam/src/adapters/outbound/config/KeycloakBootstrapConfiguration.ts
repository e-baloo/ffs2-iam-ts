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

export const IAM_KEYCLOAK_BOOTSTRAP_CALLBACK_URI = 'https://localhost:8443/auth/oidc/callback';

const KeycloakBootstrapConfigurationSchema = z
    .strictObject({
        connectionId: z.string(),
        issuer: z.string(),
        clientId: z.string(),
        clientSecret: z.string(),
        expectedSubject: z.string(),
        authorizationEndpoint: z.string(),
        tokenEndpoint: z.string(),
        jwksUri: z.string(),
        redirectUri: z.string(),
        allowInsecureLocalhost: z.boolean(),
        clockUncertaintyMs: z.number().int().safe().nonnegative().max(60_000),
    })
    .readonly();

export type KeycloakBootstrapConfiguration = z.infer<typeof KeycloakBootstrapConfigurationSchema>;

const REQUIRED_KEYS = Object.freeze([
    'IAM_KEYCLOAK_CONNECTION_ID',
    'IAM_KEYCLOAK_ISSUER',
    'IAM_KEYCLOAK_CLIENT_ID',
    'IAM_KEYCLOAK_CLIENT_SECRET',
    'IAM_KEYCLOAK_BOOTSTRAP_SUBJECT',
    'IAM_KEYCLOAK_AUTHORIZATION_ENDPOINT',
    'IAM_KEYCLOAK_TOKEN_ENDPOINT',
    'IAM_KEYCLOAK_JWKS_URI',
    'IAM_KEYCLOAK_REDIRECT_URI',
    'IAM_KEYCLOAK_CLOCK_UNCERTAINTY_MS',
] as const);

/** Reads the dedicated local confidential-client configuration without logging its values. */
export const readKeycloakBootstrapConfiguration = (
    environment: NodeJS.ProcessEnv = process.env
): KeycloakBootstrapConfiguration | undefined => {
    const hasAnyRequiredValue = REQUIRED_KEYS.some(key => environment[key] !== undefined);
    const allowInsecureValue = environment.IAM_KEYCLOAK_ALLOW_INSECURE_LOCALHOST;

    if (!hasAnyRequiredValue && allowInsecureValue === undefined) {
        return undefined;
    }

    if (environment.NODE_ENV === 'production') {
        throw new Error('The local Keycloak bootstrap flow cannot be enabled in production.');
    }

    const values = Object.fromEntries(REQUIRED_KEYS.map(key => [key, environment[key]])) as Record<
        (typeof REQUIRED_KEYS)[number],
        string | undefined
    >;

    if (REQUIRED_KEYS.some(key => typeof values[key] !== 'string' || values[key]?.length === 0)) {
        throw new Error('The local Keycloak bootstrap configuration is incomplete.');
    }

    if (allowInsecureValue !== undefined && allowInsecureValue !== 'true' && allowInsecureValue !== 'false') {
        throw new Error('The local Keycloak transport setting is invalid.');
    }

    const clockUncertaintyRaw = values.IAM_KEYCLOAK_CLOCK_UNCERTAINTY_MS;

    if (!/^\d{1,5}$/.test(clockUncertaintyRaw ?? '')) {
        throw new Error('The local Keycloak clock uncertainty setting is invalid.');
    }

    const clockUncertaintyMs = Number(clockUncertaintyRaw);

    if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs > 60_000) {
        throw new Error('The local Keycloak clock uncertainty setting is invalid.');
    }

    if (values.IAM_KEYCLOAK_REDIRECT_URI !== IAM_KEYCLOAK_BOOTSTRAP_CALLBACK_URI) {
        throw new Error('The local Keycloak callback must match the approved fixed URI.');
    }

    const expectedSubject = values.IAM_KEYCLOAK_BOOTSTRAP_SUBJECT as string;

    if (expectedSubject !== expectedSubject.trim() || expectedSubject.length > 512) {
        throw new Error('The approved local Keycloak subject is invalid.');
    }

    const configuration = KeycloakBootstrapConfigurationSchema.safeParse({
        connectionId: values.IAM_KEYCLOAK_CONNECTION_ID as string,
        issuer: values.IAM_KEYCLOAK_ISSUER as string,
        clientId: values.IAM_KEYCLOAK_CLIENT_ID as string,
        clientSecret: values.IAM_KEYCLOAK_CLIENT_SECRET as string,
        expectedSubject,
        authorizationEndpoint: values.IAM_KEYCLOAK_AUTHORIZATION_ENDPOINT as string,
        tokenEndpoint: values.IAM_KEYCLOAK_TOKEN_ENDPOINT as string,
        jwksUri: values.IAM_KEYCLOAK_JWKS_URI as string,
        redirectUri: values.IAM_KEYCLOAK_REDIRECT_URI as string,
        allowInsecureLocalhost: allowInsecureValue === 'true',
        clockUncertaintyMs,
    });

    if (!configuration.success) {
        throw new Error('The local Keycloak bootstrap configuration is invalid.');
    }

    return configuration.data;
};
