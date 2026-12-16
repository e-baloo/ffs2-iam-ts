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
import { CustomerIdSchema } from '../../domain/identifiers';
import { UnixTimestampSecondsSchema, type UnixTimestampSeconds } from '../../domain/durations';
import { UuidV7Schema } from '../../types/UuidV7';

/** Trusted IAM-owned claims used to issue one customer-bound application access token. */
export const CustomerAccessTokenClaimsSchema = z
    .strictObject({
        userId: z.string(),
        sessionId: UuidV7Schema,
        customerId: CustomerIdSchema,
        userSecurityEpoch: z.number().int().safe(),
        issuedAtSeconds: UnixTimestampSecondsSchema,
        notBeforeSeconds: UnixTimestampSecondsSchema,
        expiresAtSeconds: UnixTimestampSecondsSchema,
    })
    .readonly();

export type CustomerAccessTokenClaims = z.infer<typeof CustomerAccessTokenClaimsSchema>;

/** Signs short-lived IAM access credentials; it does not persist or publish tokens. */
export type CustomerAccessTokenPort = {
    issueCustomerAccessToken(claims: CustomerAccessTokenClaims): Promise<string>;
};

/** Verifies the configured IAM token contract without consulting request-supplied trust data. */
export type CustomerAccessTokenVerifierPort = {
    verifyCustomerAccessToken(
        token: string,
        nowSeconds: UnixTimestampSeconds
    ): Promise<CustomerAccessTokenClaims | undefined>;
};
