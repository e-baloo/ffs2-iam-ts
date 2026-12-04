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

export interface OutboxDeliveryMetricsSnapshot {
    readonly pendingCount: number;
    readonly pendingPayloadBytes: number;
    readonly oldestPendingAgeMs: number;
    readonly retryAttempts: number;
    readonly quarantinedCount: number;
    readonly publishedCount: number;
    readonly averagePublicationLagMs: number;
}

/** Read-only operational view; it contains no audit payload or event identifiers. */
export interface OutboxMetricsPort {
    readMetrics(nowMs: number): OutboxDeliveryMetricsSnapshot;
}
