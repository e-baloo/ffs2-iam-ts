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

/** Fixed route of the ordinary human login callback; the configured Keycloak redirect URI must be exactly this. */
export const IAM_HUMAN_LOGIN_CALLBACK_PATH = '/auth/login/callback';

const HumanHttpConfigurationSchema = z
    .strictObject({
        /** The one approved HTTPS origin shared by the SPA and IAM routes; also the only accepted `Origin`. */
        publicOrigin: z.string(),
        /** SPA path that continues a pending customer selection; reached by redirect, never carries a credential. */
        selectionPath: z.string(),
        /** SPA path reached once a session exists; the SPA obtains its in-memory JWT through refresh. */
        signedInPath: z.string(),
    })
    .readonly();

export type HumanHttpConfiguration = z.infer<typeof HumanHttpConfigurationSchema>;

const REQUIRED_KEYS = Object.freeze([
    'IAM_HUMAN_HTTP_PUBLIC_ORIGIN',
    'IAM_HUMAN_HTTP_SELECTION_PATH',
    'IAM_HUMAN_HTTP_SIGNED_IN_PATH',
] as const);

const INVALID_CONFIGURATION_MESSAGE = 'The human HTTP transport configuration is invalid.';
const SAFE_PATH_PATTERN = /^\/(?:[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~-]+)*)?(?![\s\S])/;
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * Reads the all-or-none browser transport settings. Returns `undefined` when none is set, which keeps the human
 * routes answering 503; any partial or malformed group fails startup instead of weakening the Origin check.
 */
export const readHumanHttpConfiguration = (
    environment: NodeJS.ProcessEnv = process.env
): HumanHttpConfiguration | undefined => {
    if (!REQUIRED_KEYS.some(key => environment[key] !== undefined)) {
        return undefined;
    }

    const [publicOrigin, selectionPath, signedInPath] = REQUIRED_KEYS.map(key => environment[key]);

    if (
        typeof publicOrigin !== 'string' ||
        typeof selectionPath !== 'string' ||
        typeof signedInPath !== 'string' ||
        !isValidPublicOrigin(publicOrigin, environment.NODE_ENV === 'production') ||
        !SAFE_PATH_PATTERN.test(selectionPath) ||
        !SAFE_PATH_PATTERN.test(signedInPath) ||
        selectionPath === signedInPath ||
        selectionPath.split('/').includes('..') ||
        signedInPath.split('/').includes('..')
    ) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    return HumanHttpConfigurationSchema.parse({ publicOrigin, selectionPath, signedInPath });
};

/**
 * The provider redirects to the registered URI, so a mismatch would silently break every login. Failing at
 * startup also keeps cookies, which are host-bound, on the same origin as the SPA.
 */
export const assertHumanLoginRedirectMatchesHttpConfiguration = (
    configuration: HumanHttpConfiguration,
    humanLoginRedirectUri: string
): void => {
    let redirect: URL;

    try {
        redirect = new URL(humanLoginRedirectUri);
    } catch {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    if (
        redirect.origin !== configuration.publicOrigin ||
        redirect.pathname !== IAM_HUMAN_LOGIN_CALLBACK_PATH ||
        redirect.search !== '' ||
        redirect.hash !== '' ||
        redirect.username !== '' ||
        redirect.password !== ''
    ) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }
};

/** HTTPS origin without path, query, fragment or credentials; plain HTTP only for loopback outside production. */
const isValidPublicOrigin = (value: string, production: boolean): boolean => {
    let url: URL;

    try {
        url = new URL(value);
    } catch {
        return false;
    }

    const isLoopbackHttp = url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname) && !production;

    return (
        (url.protocol === 'https:' || isLoopbackHttp) &&
        url.origin === value &&
        url.username === '' &&
        url.password === ''
    );
};
