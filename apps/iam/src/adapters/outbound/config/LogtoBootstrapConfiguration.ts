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

export const IAM_LOGTO_BOOTSTRAP_CALLBACK_URI = 'https://localhost:8443/auth/oidc/callback';

export interface LogtoBootstrapConfiguration {
    readonly connectionId: string;
    readonly issuer: string;
    readonly clientId: string;
    readonly clientSecret: string;
    readonly expectedSubject: string;
    readonly authorizationEndpoint: string;
    readonly tokenEndpoint: string;
    readonly jwksUri: string;
    readonly redirectUri: string;
    readonly allowInsecureLocalhost: boolean;
    readonly clockUncertaintyMs: number;
}

const REQUIRED_KEYS = Object.freeze([
    'IAM_LOGTO_CONNECTION_ID',
    'IAM_LOGTO_ISSUER',
    'IAM_LOGTO_CLIENT_ID',
    'IAM_LOGTO_CLIENT_SECRET',
    'IAM_LOGTO_BOOTSTRAP_SUBJECT',
    'IAM_LOGTO_AUTHORIZATION_ENDPOINT',
    'IAM_LOGTO_TOKEN_ENDPOINT',
    'IAM_LOGTO_JWKS_URI',
    'IAM_LOGTO_REDIRECT_URI',
    'IAM_LOGTO_CLOCK_UNCERTAINTY_MS',
] as const);

/** Reads the dedicated local confidential-client configuration without logging its values. */
export const readLogtoBootstrapConfiguration = (
    environment: NodeJS.ProcessEnv = process.env
): LogtoBootstrapConfiguration | undefined => {
    const hasAnyRequiredValue = REQUIRED_KEYS.some(key => environment[key] !== undefined);
    const allowInsecureValue = environment.IAM_LOGTO_ALLOW_INSECURE_LOCALHOST;

    if (!hasAnyRequiredValue && allowInsecureValue === undefined) {
        return undefined;
    }

    if (environment.NODE_ENV === 'production') {
        throw new Error('The local Logto bootstrap flow cannot be enabled in production.');
    }

    const values = Object.fromEntries(REQUIRED_KEYS.map(key => [key, environment[key]])) as Record<
        (typeof REQUIRED_KEYS)[number],
        string | undefined
    >;

    if (REQUIRED_KEYS.some(key => typeof values[key] !== 'string' || values[key]?.length === 0)) {
        throw new Error('The local Logto bootstrap configuration is incomplete.');
    }

    if (allowInsecureValue !== undefined && allowInsecureValue !== 'true' && allowInsecureValue !== 'false') {
        throw new Error('The local Logto transport setting is invalid.');
    }

    const clockUncertaintyRaw = values.IAM_LOGTO_CLOCK_UNCERTAINTY_MS;

    if (!/^\d{1,5}$/.test(clockUncertaintyRaw ?? '')) {
        throw new Error('The local Logto clock uncertainty setting is invalid.');
    }

    const clockUncertaintyMs = Number(clockUncertaintyRaw);

    if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs > 60_000) {
        throw new Error('The local Logto clock uncertainty setting is invalid.');
    }

    if (values.IAM_LOGTO_REDIRECT_URI !== IAM_LOGTO_BOOTSTRAP_CALLBACK_URI) {
        throw new Error('The local Logto callback must match the approved fixed URI.');
    }

    const expectedSubject = values.IAM_LOGTO_BOOTSTRAP_SUBJECT as string;

    if (expectedSubject !== expectedSubject.trim() || expectedSubject.length > 512) {
        throw new Error('The approved local Logto subject is invalid.');
    }

    return Object.freeze({
        connectionId: values.IAM_LOGTO_CONNECTION_ID as string,
        issuer: values.IAM_LOGTO_ISSUER as string,
        clientId: values.IAM_LOGTO_CLIENT_ID as string,
        clientSecret: values.IAM_LOGTO_CLIENT_SECRET as string,
        expectedSubject,
        authorizationEndpoint: values.IAM_LOGTO_AUTHORIZATION_ENDPOINT as string,
        tokenEndpoint: values.IAM_LOGTO_TOKEN_ENDPOINT as string,
        jwksUri: values.IAM_LOGTO_JWKS_URI as string,
        redirectUri: values.IAM_LOGTO_REDIRECT_URI as string,
        allowInsecureLocalhost: allowInsecureValue === 'true',
        clockUncertaintyMs,
    });
};
