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

export type OidcAuthorizationCodeExchangeRequest = {
    readonly code: string;
    readonly codeVerifier: string;
    /** Must be the exact redirect URI bound into the one-time authorization transaction. */
    readonly redirectUri: string;
};

export type OidcAuthorizationCodeExchangeResult = {
    /** Ephemeral provider token; verify immediately and never persist or log it. */
    readonly idToken: string;
};

/**
 * Exchanges one authorization code using a trusted confidential-client configuration. A provider that cannot be reached
 * or answers 5xx rejects with `OidcProviderUnavailableError`; every other failure is a generic rejection.
 */
export type OidcAuthorizationCodeExchangePort = {
    exchange(request: OidcAuthorizationCodeExchangeRequest): Promise<OidcAuthorizationCodeExchangeResult>;
};
