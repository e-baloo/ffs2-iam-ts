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
import type { HumanHttpConfiguration } from './HumanHttpConfiguration';
import { IAM_KEYCLOAK_BOOTSTRAP_CALLBACK_URI } from './KeycloakBootstrapConfiguration';

/** Fixed route of the operator login callback; the configured Keycloak redirect URI must be exactly this. */
export const IAM_OPERATOR_LOGIN_CALLBACK_PATH = '/operator/auth/login/callback';

const KeycloakOperatorLoginConfigurationSchema = z
    .strictObject({
        connectionId: z.string(),
        issuer: z.string(),
        clientId: z.string(),
        clientSecret: z.string(),
        authorizationEndpoint: z.string(),
        tokenEndpoint: z.string(),
        jwksUri: z.string(),
        redirectUri: z.string(),
        /** Operator-console path reached once a session exists; it obtains its in-memory JWT through refresh. */
        signedInPath: z.string(),
        allowInsecureLocalhost: z.boolean(),
    })
    .readonly();

export type KeycloakOperatorLoginConfiguration = z.infer<typeof KeycloakOperatorLoginConfigurationSchema>;

const REQUIRED_KEYS = Object.freeze([
    'IAM_KEYCLOAK_OPERATOR_LOGIN_CONNECTION_ID',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_ISSUER',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_ID',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_SECRET',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_AUTHORIZATION_ENDPOINT',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_TOKEN_ENDPOINT',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_JWKS_URI',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_REDIRECT_URI',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_SIGNED_IN_PATH',
] as const);

const INVALID_CONFIGURATION_MESSAGE = 'The Keycloak operator-login configuration is invalid.';
const SAFE_PATH_PATTERN = /^\/(?:[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~-]+)*)?(?![\s\S])/;

/**
 * Reads the dedicated operator-login confidential-client settings: all-or-none, and a different connection,
 * client, secret and redirect URI from both the ordinary human login and the one-time operator bootstrap, so an
 * operator sign-in can never be confused with, or replayed through, another flow. The provider clock bound is not
 * repeated here: operator proof freshness uses the single configured provider clock uncertainty.
 */
export const readKeycloakOperatorLoginConfiguration = (
    environment: NodeJS.ProcessEnv = process.env
): KeycloakOperatorLoginConfiguration | undefined => {
    const allowInsecureValue = environment.IAM_KEYCLOAK_OPERATOR_LOGIN_ALLOW_INSECURE_LOCALHOST;

    if (!REQUIRED_KEYS.some(key => environment[key] !== undefined) && allowInsecureValue === undefined) {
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

    const connectionId = values.IAM_KEYCLOAK_OPERATOR_LOGIN_CONNECTION_ID as string;
    const clientId = values.IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_ID as string;
    const clientSecret = values.IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_SECRET as string;
    const redirectUri = values.IAM_KEYCLOAK_OPERATOR_LOGIN_REDIRECT_URI as string;
    const signedInPath = values.IAM_KEYCLOAK_OPERATOR_LOGIN_SIGNED_IN_PATH as string;
    const reusesAnotherFlow = (
        [
            ['CONNECTION_ID', connectionId],
            ['CLIENT_ID', clientId],
            ['CLIENT_SECRET', clientSecret],
            ['REDIRECT_URI', redirectUri],
        ] as const
    ).some(([suffix, own]) =>
        [environment[`IAM_KEYCLOAK_HUMAN_LOGIN_${suffix}`], environment[`IAM_KEYCLOAK_${suffix}`]].includes(own)
    );

    if (
        connectionId !== connectionId.trim() ||
        connectionId.length > 128 ||
        clientId !== clientId.trim() ||
        clientId.length > 256 ||
        redirectUri !== redirectUri.trim() ||
        redirectUri === IAM_KEYCLOAK_BOOTSTRAP_CALLBACK_URI ||
        !SAFE_PATH_PATTERN.test(signedInPath) ||
        signedInPath.split('/').includes('..') ||
        reusesAnotherFlow
    ) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const configuration = KeycloakOperatorLoginConfigurationSchema.safeParse({
        connectionId,
        issuer: values.IAM_KEYCLOAK_OPERATOR_LOGIN_ISSUER as string,
        clientId,
        clientSecret,
        authorizationEndpoint: values.IAM_KEYCLOAK_OPERATOR_LOGIN_AUTHORIZATION_ENDPOINT as string,
        tokenEndpoint: values.IAM_KEYCLOAK_OPERATOR_LOGIN_TOKEN_ENDPOINT as string,
        jwksUri: values.IAM_KEYCLOAK_OPERATOR_LOGIN_JWKS_URI as string,
        redirectUri,
        signedInPath,
        allowInsecureLocalhost: allowInsecureValue === 'true',
    });

    if (!configuration.success) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    return configuration.data;
};

/**
 * The provider redirects to the registered URI, and the cookies are host-bound, so the operator callback must live
 * on the one approved public origin at its fixed path; failing at startup beats a silently broken sign-in.
 */
export const assertOperatorLoginRedirectMatchesHttpConfiguration = (
    http: HumanHttpConfiguration,
    operatorLoginRedirectUri: string
): void => {
    let redirect: URL;

    try {
        redirect = new URL(operatorLoginRedirectUri);
    } catch {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    if (
        redirect.origin !== http.publicOrigin ||
        redirect.pathname !== IAM_OPERATOR_LOGIN_CALLBACK_PATH ||
        redirect.search !== '' ||
        redirect.hash !== '' ||
        redirect.username !== '' ||
        redirect.password !== ''
    ) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }
};
