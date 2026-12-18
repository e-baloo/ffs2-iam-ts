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

import { createRemoteJWKSet, errors, jwtVerify, type JWTVerifyGetKey } from 'jose';
import { z } from 'zod';
import type { AuthenticationEvidencePort, VerifiedAuthenticationEvidence } from '../../../application/authentication/AuthenticationEvidencePort';
import {
    AUTHENTICATION_PROOF_VERSION,
    AuthenticationProofV1Schema,
    type AuthenticationProofV1,
} from '../../../application/authentication/AuthenticationProof';
import { OidcProviderUnavailableError } from '../../../application/ports/OidcProviderUnavailableError';

/**
 * Private AMR value configured on Keycloak's required WebAuthn Passwordless execution.
 * Its mapping to UV=true is valid only with the separately qualified realm policy.
 */
export const KEYCLOAK_WEBAUTHN_UV_AMR = 'urn:ffs2:iam:amr:webauthn-uv';
export const KEYCLOAK_AUTH_TIME_PRECISION_MS = 1_000;

const MAX_ID_TOKEN_LENGTH = 32_768;
const MAX_ID_TOKEN_AGE_SECONDS = 60 * 60;

const KeycloakIdTokenClaimsSchema = z.object({
    iss: z.string().url(),
    sub: z.string().min(1).max(512),
    aud: z.union([z.string().min(1), z.array(z.string().min(1)).min(1)]),
    azp: z.string().min(1).optional(),
    exp: z.number().int().positive().safe(),
    iat: z.number().int().positive().safe(),
    nonce: z.string().min(1),
    auth_time: z.number().int().positive().safe(),
    amr: z.array(z.string().min(1)).optional(),
});

type KeycloakIdTokenClaims = z.infer<typeof KeycloakIdTokenClaimsSchema>;

export type KeycloakAuthenticationEvidenceConfiguration = {
    /** Exact trusted issuer from the approved Keycloak OIDC discovery document. */
    readonly issuer: string;
    readonly clientId: string;
    /** Trusted JWKS URI from discovery; it must share the configured issuer origin. */
    readonly jwksUri: string;
    /** Explicitly enabled only for an isolated loopback development provider. */
    readonly allowInsecureLocalhost?: boolean;
};

export class KeycloakAuthenticationEvidenceError extends Error {
    constructor() {
        super('The Keycloak ID token did not provide valid, qualifying authentication evidence.');
        this.name = 'KeycloakAuthenticationEvidenceError';
    }
}

/**
 * Verifies a Keycloak ID token and maps the configured Keycloak WebAuthn AMR marker
 * into the IAM-owned v1 proof payload. The marker alone does not establish UV: the
 * Keycloak realm must enforce a required passwordless WebAuthn execution with UV
 * required, and this mapping remains release-gated until positive/negative flows pass.
 * This adapter does not authorize, persist sessions, create an application JWT, or
 * expose an HTTP endpoint.
 */
export class KeycloakAuthenticationEvidenceAdapter implements AuthenticationEvidencePort {
    private readonly keyResolver: JWTVerifyGetKey;

    constructor(
        private readonly configuration: KeycloakAuthenticationEvidenceConfiguration,
        keyResolver?: JWTVerifyGetKey
    ) {
        assertTrustedProviderConfiguration(configuration);
        this.keyResolver = classifyKeyRetrievalFailures(
            keyResolver ?? createRemoteJWKSet(new URL(configuration.jwksUri), { timeoutDuration: 5_000 })
        );
    }

    async verifyAndMapIdToken(idToken: string, expectedNonce: string): Promise<VerifiedAuthenticationEvidence> {
        if (
            typeof idToken !== 'string' ||
            typeof expectedNonce !== 'string' ||
            idToken.length === 0 ||
            idToken.length > MAX_ID_TOKEN_LENGTH ||
            expectedNonce.length === 0
        ) {
            throw new KeycloakAuthenticationEvidenceError();
        }

        try {
            const { payload, protectedHeader } = await jwtVerify(idToken, this.keyResolver, {
                issuer: this.configuration.issuer,
                audience: this.configuration.clientId,
                algorithms: ['RS256'],
                requiredClaims: ['iss', 'sub', 'aud', 'exp', 'iat', 'nonce', 'auth_time'],
                maxTokenAge: MAX_ID_TOKEN_AGE_SECONDS,
                clockTolerance: 0,
            });

            if (protectedHeader.alg !== 'RS256') {
                throw new KeycloakAuthenticationEvidenceError();
            }

            const parsedClaims = KeycloakIdTokenClaimsSchema.safeParse(payload);

            if (!parsedClaims.success || parsedClaims.data.nonce !== expectedNonce) {
                throw new KeycloakAuthenticationEvidenceError();
            }

            assertAuthorizedParty(parsedClaims.data, this.configuration.clientId);
            return mapQualifyingClaims(parsedClaims.data);
        } catch (error) {
            if (error instanceof OidcProviderUnavailableError) {
                throw error;
            }

            // Do not leak tokens, provider responses, key material, or raw JOSE errors.
            throw new KeycloakAuthenticationEvidenceError();
        }
    }
}

/**
 * A key set that cannot be retrieved says nothing about the token: no answer, a timeout, a non-200 response or an
 * unusable document means the provider is unavailable. A set that is retrieved but holds no usable key for the token
 * (no matching or several matching keys) still rejects the token.
 */
const classifyKeyRetrievalFailures =
    (resolver: JWTVerifyGetKey): JWTVerifyGetKey =>
    async (protectedHeader, token) => {
        try {
            return await resolver(protectedHeader, token);
        } catch (error) {
            throw isKeyRetrievalFailure(error) ? new OidcProviderUnavailableError() : error;
        }
    };

const isKeyRetrievalFailure = (error: unknown): boolean =>
    !(error instanceof errors.JOSEError) ||
    error instanceof errors.JWKSTimeout ||
    error instanceof errors.JWKSInvalid ||
    error.code === 'ERR_JOSE_GENERIC';

const mapQualifyingClaims = (claims: KeycloakIdTokenClaims): VerifiedAuthenticationEvidence => {
    if (
        !Array.isArray(claims.amr) ||
        claims.auth_time > claims.iat ||
        claims.exp <= claims.iat
    ) {
        throw new KeycloakAuthenticationEvidenceError();
    }

    const amr = new Set(claims.amr);

    if (!amr.has(KEYCLOAK_WEBAUTHN_UV_AMR)) {
        throw new KeycloakAuthenticationEvidenceError();
    }

    const authenticatedAtMs = claims.auth_time * KEYCLOAK_AUTH_TIME_PRECISION_MS;

    if (!Number.isSafeInteger(authenticatedAtMs)) {
        throw new KeycloakAuthenticationEvidenceError();
    }

    const proof: AuthenticationProofV1 = AuthenticationProofV1Schema.parse({
        version: AUTHENTICATION_PROOF_VERSION,
        method: 'webauthn',
        uv: true,
        authenticated_at_ms: authenticatedAtMs,
    });

    return Object.freeze({
        issuer: claims.iss,
        subject: claims.sub,
        proof: Object.freeze(proof),
        timestampPrecisionMs: KEYCLOAK_AUTH_TIME_PRECISION_MS,
    });
};

const assertAuthorizedParty = (claims: KeycloakIdTokenClaims, clientId: string): void => {
    if (claims.azp !== undefined && claims.azp !== clientId) {
        throw new KeycloakAuthenticationEvidenceError();
    }

    if (Array.isArray(claims.aud) && claims.aud.length > 1 && claims.azp !== clientId) {
        throw new KeycloakAuthenticationEvidenceError();
    }
};

const assertTrustedProviderConfiguration = (configuration: KeycloakAuthenticationEvidenceConfiguration): void => {
    if (configuration.clientId.trim().length === 0 || configuration.clientId !== configuration.clientId.trim()) {
        throw new Error('KEYCLOAK_CLIENT_ID must be non-empty and contain no surrounding whitespace.');
    }

    let issuer: URL;
    let jwksUri: URL;

    try {
        issuer = new URL(configuration.issuer);
        jwksUri = new URL(configuration.jwksUri);
    } catch {
        throw new Error('Keycloak issuer and JWKS URI must be absolute HTTPS URLs.');
    }

    if (
        !isAllowedProviderUrl(issuer, configuration.allowInsecureLocalhost === true) ||
        !isAllowedProviderUrl(jwksUri, configuration.allowInsecureLocalhost === true) ||
        issuer.username.length > 0 ||
        issuer.password.length > 0 ||
        issuer.search.length > 0 ||
        issuer.hash.length > 0 ||
        jwksUri.username.length > 0 ||
        jwksUri.password.length > 0 ||
        jwksUri.search.length > 0 ||
        jwksUri.hash.length > 0 ||
        issuer.origin !== jwksUri.origin ||
        configuration.issuer !== issuer.toString().replace(/\/$/, '')
    ) {
        throw new Error('Keycloak issuer and JWKS URI must be trusted, canonical secure URLs on the same origin.');
    }
};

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
