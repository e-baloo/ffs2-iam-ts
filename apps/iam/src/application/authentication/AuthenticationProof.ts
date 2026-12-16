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

export const AUTHENTICATION_PROOF_CLAIM = 'urn:ffs2:iam:authn-proof';
export const AUTHENTICATION_PROOF_VERSION = 1;
export const AUTHENTICATION_PROOF_MAX_AGE_MS = 5 * 60 * 1_000;

export const AuthenticationProofV1Schema = z
    .object({
        version: z.literal(AUTHENTICATION_PROOF_VERSION),
        method: z.literal('webauthn'),
        uv: z.literal(true),
        authenticated_at_ms: z.number().int().positive().safe(),
    })
    .strict();

export type AuthenticationProofV1 = z.infer<typeof AuthenticationProofV1Schema>;

export const AuthenticationProofFreshnessUncertaintySchema = z
    .object({
        /** Maximum configured provider-to-IAM clock uncertainty. */
        clockUncertaintyMs: z.number().int().safe().nonnegative(),
        /** Resolution of the provider timestamp; Keycloak `auth_time` is seconds when requested. */
        timestampPrecisionMs: z.number().int().safe().positive(),
    })
    .readonly();

export type AuthenticationProofFreshnessUncertainty = z.infer<
    typeof AuthenticationProofFreshnessUncertaintySchema
>;

/**
 * Applies the strict proof-age predicate at the sensitive-effect decision point.
 * All inputs are required so callers cannot accidentally invent a clock allowance.
 */
export const isAuthenticationProofFreshAt = (
    value: unknown,
    nowMs: number,
    uncertainty: AuthenticationProofFreshnessUncertainty
): value is AuthenticationProofV1 => {
    const proof = AuthenticationProofV1Schema.safeParse(value);
    const parsedUncertainty = AuthenticationProofFreshnessUncertaintySchema.safeParse(uncertainty);

    if (!proof.success || !parsedUncertainty.success || !Number.isSafeInteger(nowMs) || nowMs < 0) {
        return false;
    }

    const validatedUncertainty = parsedUncertainty.data;

    const rawAgeMs = nowMs - proof.data.authenticated_at_ms;

    if (!Number.isSafeInteger(rawAgeMs) || rawAgeMs < -validatedUncertainty.clockUncertaintyMs) {
        return false;
    }

    const worstCaseAgeMs =
        rawAgeMs + validatedUncertainty.clockUncertaintyMs + validatedUncertainty.timestampPrecisionMs - 1;

    return (
        Number.isSafeInteger(worstCaseAgeMs) &&
        worstCaseAgeMs >= 0 &&
        worstCaseAgeMs < AUTHENTICATION_PROOF_MAX_AGE_MS
    );
};
