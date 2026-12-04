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

export interface LeasedOutboxEvent {
    readonly eventId: string;
    readonly schemaVersion: number;
    readonly payloadJson: string;
    readonly retryCount: number;
    readonly leaseOwner: string;
}

export interface OutboxClaimRequest {
    readonly nowMs: number;
    readonly leaseExpiresAtMs: number;
    readonly leaseOwner: string;
    readonly limit: number;
}

export interface OutboxFailureUpdate {
    readonly eventId: string;
    readonly leaseOwner: string;
    readonly nowMs: number;
    readonly nextAttemptAtMs: number;
    readonly quarantine: boolean;
    readonly safeErrorCode: string;
}

/** Durable lease/fencing operations; every method commits locally before returning. */
export interface OutboxDeliveryPort {
    claimBatch(request: OutboxClaimRequest): readonly LeasedOutboxEvent[];
    markPublished(eventId: string, leaseOwner: string, publishedAtMs: number): boolean;
    recordFailure(update: OutboxFailureUpdate): boolean;
}
