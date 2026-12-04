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

export interface AuditWriteMetricsSnapshot {
    readonly writesSucceeded: number;
    readonly writesFailed: number;
    readonly consecutiveFailures: number;
    readonly degraded: boolean;
    readonly latencyCount: number;
    readonly latencyTotalMs: number;
    readonly latencyMaximumMs: number;
}

/** Process-local telemetry only; it is not durable audit evidence or an alert transport. */
export interface AuditWriteMetricsPort {
    recordWrite(durationMs: number, succeeded: boolean): void;
    snapshot(): AuditWriteMetricsSnapshot;
}
