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

import type {
    AuditWriteMetricsPort,
    AuditWriteMetricsSnapshot,
} from '../../../application/ports/AuditWriteMetricsPort';

/** Volatile counters for export to an external monitor; restart resets these values. */
export class InMemoryAuditWriteMetricsAdapter implements AuditWriteMetricsPort {
    private writesSucceeded = 0;
    private writesFailed = 0;
    private consecutiveFailures = 0;
    private latencyCount = 0;
    private latencyTotalMs = 0;
    private latencyMaximumMs = 0;

    recordWrite(durationMs: number, succeeded: boolean): void {
        if (!Number.isFinite(durationMs) || durationMs < 0) {
            return;
        }

        this.latencyCount += 1;
        this.latencyTotalMs += durationMs;
        this.latencyMaximumMs = Math.max(this.latencyMaximumMs, durationMs);

        if (succeeded) {
            this.writesSucceeded += 1;
            this.consecutiveFailures = 0;
        } else {
            this.writesFailed += 1;
            this.consecutiveFailures += 1;
        }
    }

    snapshot(): AuditWriteMetricsSnapshot {
        return Object.freeze({
            writesSucceeded: this.writesSucceeded,
            writesFailed: this.writesFailed,
            consecutiveFailures: this.consecutiveFailures,
            degraded: this.consecutiveFailures > 0,
            latencyCount: this.latencyCount,
            latencyTotalMs: this.latencyTotalMs,
            latencyMaximumMs: this.latencyMaximumMs,
        });
    }
}
