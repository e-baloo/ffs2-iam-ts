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


/** One public signing key as published to token consumers: the exact members of an RS256 JWK, never private material. */
export type PublishedSigningJwk = Readonly<{
    kty: 'RSA';
    use: 'sig';
    alg: 'RS256';
    kid: string;
    n: string;
    e: string;
}>;

export type PublishedKeySet = Readonly<{ keys: readonly PublishedSigningJwk[] }>;

/**
 * The public keys that verify IAM-issued access tokens (customer, operator and machine profiles share one issuer and
 * one keyring). It answers from the snapshot currently in force, so a trusted reload is visible on the next call, and
 * it is `undefined` when no verification keyring is configured.
 */
export type AccessTokenPublicKeySetPort = {
    currentPublicKeySet(): PublishedKeySet | undefined;
};
