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
import { UnixTimestampSecondsSchema, type UnixTimestampSeconds } from '../../domain/durations';
import { UuidV7Schema } from '../../types/UuidV7';

/**
 * Trusted IAM-owned claims of one global platform-operator access token. It deliberately has no customer: an
 * operator session is not bound to a customer, and the token carries no customer authority.
 */
export const OperatorAccessTokenClaimsSchema = z
    .strictObject({
        userId: z.string(),
        sessionId: UuidV7Schema,
        userSecurityEpoch: z.number().int().safe(),
        issuedAtSeconds: UnixTimestampSecondsSchema,
        notBeforeSeconds: UnixTimestampSecondsSchema,
        expiresAtSeconds: UnixTimestampSecondsSchema,
    })
    .readonly();

export type OperatorAccessTokenClaims = z.infer<typeof OperatorAccessTokenClaimsSchema>;

/** Signs short-lived operator access credentials; it does not persist or publish tokens. */
export type OperatorAccessTokenPort = {
    issueOperatorAccessToken(claims: OperatorAccessTokenClaims): Promise<string>;
};

/** Verifies the pinned operator token contract (own audience, no customer claim) with trusted keys only. */
export type OperatorAccessTokenVerifierPort = {
    verifyOperatorAccessToken(token: string, nowSeconds: UnixTimestampSeconds): Promise<OperatorAccessTokenClaims | undefined>;
};

/** Shared atomic signer/verifier availability for internal DI composition. */
export type OperatorAccessTokenRuntimePort = {
    readonly hasOperatorSigner: boolean;
    readonly hasOperatorVerifier: boolean;
};
