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

/**
 * The upstream OIDC provider could not be reached or answered with a server error (transport failure, timeout,
 * HTTP 5xx, unusable key set). It says nothing about the credential being presented: unlike a rejected code or
 * token, the caller may retry later, so transports answer 503 rather than a client failure. It carries no provider
 * output, URL or token.
 */
export class OidcProviderUnavailableError extends Error {
    constructor() {
        super('The OIDC provider is unavailable.');
        this.name = 'OidcProviderUnavailableError';
    }
}
