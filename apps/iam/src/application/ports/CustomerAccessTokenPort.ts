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

import type { CustomerId } from '../../domain/identifiers';
import type { UnixTimestampSeconds } from '../../domain/durations';
import type { UuidV7 } from '../../types/UuidV7';

/** Trusted IAM-owned claims used to issue one customer-bound application access token. */
export interface CustomerAccessTokenClaims {
    readonly userId: string;
    readonly sessionId: UuidV7;
    readonly customerId: CustomerId;
    readonly userSecurityEpoch: number;
    readonly issuedAtSeconds: UnixTimestampSeconds;
    readonly notBeforeSeconds: UnixTimestampSeconds;
    readonly expiresAtSeconds: UnixTimestampSeconds;
}

/** Signs short-lived IAM access credentials; it does not persist or publish tokens. */
export interface CustomerAccessTokenPort {
    issueCustomerAccessToken(claims: CustomerAccessTokenClaims): Promise<string>;
}

/** Verifies the configured IAM token contract without consulting request-supplied trust data. */
export interface CustomerAccessTokenVerifierPort {
    verifyCustomerAccessToken(
        token: string,
        nowSeconds: UnixTimestampSeconds
    ): Promise<CustomerAccessTokenClaims | undefined>;
}
