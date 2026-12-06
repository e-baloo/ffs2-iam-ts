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

import type { AuthenticationProofV1 } from './AuthenticationProof';

export interface VerifiedAuthenticationEvidence {
    readonly issuer: string;
    /** Opaque OIDC subject; never parse it as a UUID or infer it from email. */
    readonly subject: string;
    readonly proof: AuthenticationProofV1;
    readonly timestampPrecisionMs: number;
}

/** Validates provider-signed OIDC evidence and maps only approved proof profiles. */
export interface AuthenticationEvidencePort {
    verifyAndMapIdToken(idToken: string, expectedNonce: string): Promise<VerifiedAuthenticationEvidence>;
}
