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

const KeycloakMachineClientCredentialsConfigurationSchema = z
    .strictObject({
        issuer: z.string(),
        tokenEndpoint: z.string(),
        jwksUri: z.string(),
        /** Explicitly enabled only for an isolated loopback development provider. */
        allowInsecureLocalhost: z.boolean(),
    })
    .readonly();

export type KeycloakMachineClientCredentialsConfiguration = z.infer<
    typeof KeycloakMachineClientCredentialsConfigurationSchema
>;

const REQUIRED_KEYS = Object.freeze([
    'IAM_KEYCLOAK_MACHINE_ISSUER',
    'IAM_KEYCLOAK_MACHINE_TOKEN_ENDPOINT',
    'IAM_KEYCLOAK_MACHINE_JWKS_URI',
] as const);

const INVALID_CONFIGURATION_MESSAGE = 'The Keycloak machine-client credential configuration is invalid.';

/** Reads an all-or-nothing trusted provider configuration without logging its values. */
export const readKeycloakMachineClientCredentialsConfiguration = (
    environment: NodeJS.ProcessEnv = process.env
): KeycloakMachineClientCredentialsConfiguration | undefined => {
    const allowInsecureValue = environment.IAM_KEYCLOAK_MACHINE_ALLOW_INSECURE_LOCALHOST;
    const hasAnyRequiredValue = REQUIRED_KEYS.some(key => environment[key] !== undefined);

    if (!hasAnyRequiredValue && allowInsecureValue === undefined) {
        return undefined;
    }

    if (
        (allowInsecureValue !== undefined && allowInsecureValue !== 'true' && allowInsecureValue !== 'false') ||
        (environment.NODE_ENV === 'production' && allowInsecureValue === 'true')
    ) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const values = Object.fromEntries(REQUIRED_KEYS.map(key => [key, environment[key]])) as Record<
        (typeof REQUIRED_KEYS)[number],
        string | undefined
    >;

    if (REQUIRED_KEYS.some(key => typeof values[key] !== 'string' || values[key]?.length === 0)) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const issuer = values.IAM_KEYCLOAK_MACHINE_ISSUER as string;
    const tokenEndpoint = values.IAM_KEYCLOAK_MACHINE_TOKEN_ENDPOINT as string;
    const jwksUri = values.IAM_KEYCLOAK_MACHINE_JWKS_URI as string;
    const allowInsecureLocalhost = allowInsecureValue === 'true';

    if (!areTrustedCanonicalProviderUrls(issuer, tokenEndpoint, jwksUri, allowInsecureLocalhost)) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    const configuration = KeycloakMachineClientCredentialsConfigurationSchema.safeParse({
        issuer,
        tokenEndpoint,
        jwksUri,
        allowInsecureLocalhost,
    });

    if (!configuration.success) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    return configuration.data;
};

export const areTrustedCanonicalProviderUrls = (
    issuerValue: string,
    tokenEndpointValue: string,
    jwksUriValue: string,
    allowInsecureLocalhost: boolean
): boolean => {
    let issuer: URL;
    let tokenEndpoint: URL;
    let jwksUri: URL;

    try {
        issuer = new URL(issuerValue);
        tokenEndpoint = new URL(tokenEndpointValue);
        jwksUri = new URL(jwksUriValue);
    } catch {
        return false;
    }

    return (
        isAllowedProviderUrl(issuer, allowInsecureLocalhost) &&
        isAllowedProviderUrl(tokenEndpoint, allowInsecureLocalhost) &&
        isAllowedProviderUrl(jwksUri, allowInsecureLocalhost) &&
        hasSafeAuthority(issuer) &&
        hasSafeAuthority(tokenEndpoint) &&
        hasSafeAuthority(jwksUri) &&
        issuer.origin === tokenEndpoint.origin &&
        issuer.origin === jwksUri.origin &&
        hasNoQueryOrHash(issuer) &&
        hasNoQueryOrHash(tokenEndpoint) &&
        hasNoQueryOrHash(jwksUri) &&
        issuerValue === issuer.toString().replace(/\/$/, '') &&
        tokenEndpointValue === tokenEndpoint.toString() &&
        jwksUriValue === jwksUri.toString()
    );
};

const hasSafeAuthority = (url: URL): boolean => url.username.length === 0 && url.password.length === 0;

const hasNoQueryOrHash = (url: URL): boolean => url.search.length === 0 && url.hash.length === 0;

const isAllowedProviderUrl = (url: URL, allowInsecureLocalhost: boolean): boolean => {
    if (url.protocol === 'https:') {
        return true;
    }

    const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');

    return (
        allowInsecureLocalhost &&
        url.protocol === 'http:' &&
        (hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1')
    );
};
