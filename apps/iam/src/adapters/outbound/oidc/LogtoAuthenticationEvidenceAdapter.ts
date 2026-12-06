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

import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from 'jose';
import { z } from 'zod';
import type { AuthenticationEvidencePort, VerifiedAuthenticationEvidence } from '../../../application/authentication/AuthenticationEvidencePort';
import {
    AUTHENTICATION_PROOF_VERSION,
    AuthenticationProofV1Schema,
    type AuthenticationProofV1,
} from '../../../application/authentication/AuthenticationProof';

export const LOGTO_WEBAUTHN_MFA_ACR = 'urn:logto:acr:mfa';
export const LOGTO_WEBAUTHN_AMR_VALUES = Object.freeze(['mfa', 'pop', 'user'] as const);
export const LOGTO_AUTH_TIME_PRECISION_MS = 1_000;

const MAX_ID_TOKEN_LENGTH = 32_768;
const MAX_ID_TOKEN_AGE_SECONDS = 60 * 60;

const LogtoIdTokenClaimsSchema = z.object({
    iss: z.string().url(),
    sub: z.string().min(1).max(512),
    aud: z.union([z.string().min(1), z.array(z.string().min(1)).min(1)]),
    azp: z.string().min(1).optional(),
    exp: z.number().int().positive().safe(),
    iat: z.number().int().positive().safe(),
    nonce: z.string().min(1),
    auth_time: z.number().int().positive().safe(),
    acr: z.string().optional(),
    amr: z.array(z.string().min(1)).optional(),
});

type LogtoIdTokenClaims = z.infer<typeof LogtoIdTokenClaimsSchema>;

export interface LogtoAuthenticationEvidenceConfiguration {
    /** Exact trusted issuer from the approved Logto OIDC discovery document. */
    readonly issuer: string;
    readonly clientId: string;
    /** Trusted JWKS URI from discovery; it must share the configured issuer origin. */
    readonly jwksUri: string;
    /** Explicitly enabled only for an isolated loopback development provider. */
    readonly allowInsecureLocalhost?: boolean;
}

export class LogtoAuthenticationEvidenceError extends Error {
    constructor() {
        super('The Logto ID token did not provide valid, qualifying authentication evidence.');
        this.name = 'LogtoAuthenticationEvidenceError';
    }
}

/**
 * Verifies a Logto ID token and maps only Logto's documented UV WebAuthn profile
 * into the IAM-owned v1 proof payload. This adapter does not perform authorization,
 * persist sessions, create an application JWT, or expose an HTTP endpoint.
 */
export class LogtoAuthenticationEvidenceAdapter implements AuthenticationEvidencePort {
    private readonly keyResolver: JWTVerifyGetKey;

    constructor(
        private readonly configuration: LogtoAuthenticationEvidenceConfiguration,
        keyResolver?: JWTVerifyGetKey
    ) {
        assertTrustedProviderConfiguration(configuration);
        this.keyResolver = keyResolver ?? createRemoteJWKSet(new URL(configuration.jwksUri), { timeoutDuration: 5_000 });
    }

    async verifyAndMapIdToken(idToken: string, expectedNonce: string): Promise<VerifiedAuthenticationEvidence> {
        if (
            typeof idToken !== 'string' ||
            typeof expectedNonce !== 'string' ||
            idToken.length === 0 ||
            idToken.length > MAX_ID_TOKEN_LENGTH ||
            expectedNonce.length === 0
        ) {
            throw new LogtoAuthenticationEvidenceError();
        }

        try {
            const { payload, protectedHeader } = await jwtVerify(idToken, this.keyResolver, {
                issuer: this.configuration.issuer,
                audience: this.configuration.clientId,
                algorithms: ['ES384'],
                requiredClaims: ['iss', 'sub', 'aud', 'exp', 'iat', 'nonce', 'auth_time'],
                maxTokenAge: MAX_ID_TOKEN_AGE_SECONDS,
                clockTolerance: 0,
            });

            if (protectedHeader.alg !== 'ES384') {
                throw new LogtoAuthenticationEvidenceError();
            }

            const parsedClaims = LogtoIdTokenClaimsSchema.safeParse(payload);

            if (!parsedClaims.success || parsedClaims.data.nonce !== expectedNonce) {
                throw new LogtoAuthenticationEvidenceError();
            }

            assertAuthorizedParty(parsedClaims.data, this.configuration.clientId);
            return mapQualifyingClaims(parsedClaims.data);
        } catch {
            // Do not leak tokens, provider responses, key material, or raw JOSE errors.
            throw new LogtoAuthenticationEvidenceError();
        }
    }
}

const mapQualifyingClaims = (claims: LogtoIdTokenClaims): VerifiedAuthenticationEvidence => {
    if (
        claims.acr !== LOGTO_WEBAUTHN_MFA_ACR ||
        !Array.isArray(claims.amr) ||
        claims.auth_time > claims.iat ||
        claims.exp <= claims.iat
    ) {
        throw new LogtoAuthenticationEvidenceError();
    }

    const amr = new Set(claims.amr);

    if (!LOGTO_WEBAUTHN_AMR_VALUES.every((value) => amr.has(value))) {
        throw new LogtoAuthenticationEvidenceError();
    }

    const authenticatedAtMs = claims.auth_time * LOGTO_AUTH_TIME_PRECISION_MS;

    if (!Number.isSafeInteger(authenticatedAtMs)) {
        throw new LogtoAuthenticationEvidenceError();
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
        timestampPrecisionMs: LOGTO_AUTH_TIME_PRECISION_MS,
    });
};

const assertAuthorizedParty = (claims: LogtoIdTokenClaims, clientId: string): void => {
    if (claims.azp !== undefined && claims.azp !== clientId) {
        throw new LogtoAuthenticationEvidenceError();
    }

    if (Array.isArray(claims.aud) && claims.aud.length > 1 && claims.azp !== clientId) {
        throw new LogtoAuthenticationEvidenceError();
    }
};

const assertTrustedProviderConfiguration = (configuration: LogtoAuthenticationEvidenceConfiguration): void => {
    if (configuration.clientId.trim().length === 0 || configuration.clientId !== configuration.clientId.trim()) {
        throw new Error('LOGTO_CLIENT_ID must be non-empty and contain no surrounding whitespace.');
    }

    let issuer: URL;
    let jwksUri: URL;

    try {
        issuer = new URL(configuration.issuer);
        jwksUri = new URL(configuration.jwksUri);
    } catch {
        throw new Error('Logto issuer and JWKS URI must be absolute HTTPS URLs.');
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
        throw new Error('Logto issuer and JWKS URI must be trusted, canonical secure URLs on the same origin.');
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
