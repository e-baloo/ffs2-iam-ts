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

export interface OidcLoginTransaction {
    readonly connectionId: string;
    readonly issuer: string;
    readonly clientId: string;
    readonly redirectUri: string;
    /** Opaque OIDC nonce, retained only for this short-lived login transaction. */
    readonly nonce: string;
    /** PKCE verifier, retained only in process memory until one-time callback consumption. */
    readonly codeVerifier: string;
    readonly createdAtMs: number;
    readonly expiresAtMs: number;
}

export interface BegunOidcLoginTransaction {
    /** Returned to the browser only as the OIDC `state` parameter. */
    readonly state: string;
    /** Returned only so the HTTP boundary can set its HttpOnly browser-binding cookie. */
    readonly browserBindingToken: string;
    /** Included only in the provider authorization URL; never returned separately to the HTTP caller. */
    readonly nonce: string;
    readonly codeChallenge: string;
    readonly expiresAtMs: number;
}

export type OidcLoginTransactionStartInput = Omit<OidcLoginTransaction, 'nonce' | 'codeVerifier'>;

/** Process-local, single-use OIDC transaction storage; implementations must not persist raw secrets. */
export interface OidcLoginTransactionPort {
    begin(transaction: OidcLoginTransactionStartInput, nowMs: number): BegunOidcLoginTransaction;
    consume(
        state: string,
        browserBindingToken: string,
        nowMs: number
    ): OidcLoginTransaction | undefined;
}
