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

import { describe, expect, it } from 'vitest';
import {
    AUTHENTICATION_PROOF_CLAIM,
    AUTHENTICATION_PROOF_MAX_AGE_MS,
    AuthenticationProofV1Schema,
    isAuthenticationProofFreshAt,
} from './AuthenticationProof';

const proof = {
    version: 1,
    method: 'webauthn',
    uv: true,
    authenticated_at_ms: 1_000_000,
} as const;

describe('AuthenticationProofV1Schema', () => {
    it('keeps the approved claim name and strict v1 shape', () => {
        expect(AUTHENTICATION_PROOF_CLAIM).toBe('urn:ffs2:iam:authn-proof');
        expect(AuthenticationProofV1Schema.parse(proof)).toEqual(proof);
        expect(AuthenticationProofV1Schema.safeParse({ ...proof, extra: true }).success).toBe(false);
        expect(AuthenticationProofV1Schema.safeParse({ ...proof, uv: false }).success).toBe(false);
    });
});

describe('isAuthenticationProofFreshAt', () => {
    it('accepts an age strictly below five minutes after uncertainty', () => {
        expect(
            isAuthenticationProofFreshAt(
                proof,
                proof.authenticated_at_ms + AUTHENTICATION_PROOF_MAX_AGE_MS - 2,
                { clockUncertaintyMs: 1, timestampPrecisionMs: 1 }
            )
        ).toBe(true);
    });

    it('rejects an age exactly five minutes after uncertainty', () => {
        expect(
            isAuthenticationProofFreshAt(
                proof,
                proof.authenticated_at_ms + AUTHENTICATION_PROOF_MAX_AGE_MS - 1,
                { clockUncertaintyMs: 1, timestampPrecisionMs: 1 }
            )
        ).toBe(false);
    });

    it('accounts conservatively for Keycloak whole-second auth_time precision', () => {
        expect(
            isAuthenticationProofFreshAt(
                proof,
                proof.authenticated_at_ms + AUTHENTICATION_PROOF_MAX_AGE_MS - 1_000,
                { clockUncertaintyMs: 0, timestampPrecisionMs: 1_000 }
            )
        ).toBe(true);

        expect(
            isAuthenticationProofFreshAt(
                proof,
                proof.authenticated_at_ms + AUTHENTICATION_PROOF_MAX_AGE_MS - 999,
                { clockUncertaintyMs: 0, timestampPrecisionMs: 1_000 }
            )
        ).toBe(false);
    });

    it('only accepts future timestamps within configured clock uncertainty', () => {
        expect(
            isAuthenticationProofFreshAt(proof, proof.authenticated_at_ms - 100, {
                clockUncertaintyMs: 100,
                timestampPrecisionMs: 1,
            })
        ).toBe(true);

        expect(
            isAuthenticationProofFreshAt(proof, proof.authenticated_at_ms - 101, {
                clockUncertaintyMs: 100,
                timestampPrecisionMs: 1,
            })
        ).toBe(false);
    });

    it('fails closed on malformed proof, time, or uncertainty inputs', () => {
        expect(isAuthenticationProofFreshAt({ ...proof, method: 'pwd' }, 1_000_000, {
            clockUncertaintyMs: 0,
            timestampPrecisionMs: 1,
        })).toBe(false);
        expect(isAuthenticationProofFreshAt(proof, Number.NaN, {
            clockUncertaintyMs: 0,
            timestampPrecisionMs: 1,
        })).toBe(false);
        expect(isAuthenticationProofFreshAt(proof, -1, {
            clockUncertaintyMs: 0,
            timestampPrecisionMs: 1,
        })).toBe(false);
        expect(isAuthenticationProofFreshAt(proof, 1_000_000, {
            clockUncertaintyMs: -1,
            timestampPrecisionMs: 1,
        })).toBe(false);
        expect(isAuthenticationProofFreshAt(proof, 1_000_000, null as never)).toBe(false);
    });
});
