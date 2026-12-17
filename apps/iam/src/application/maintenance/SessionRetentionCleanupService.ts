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

import type { ClockPort } from '../ports/ClockPort';
import type { SessionRetentionMaintenancePort } from '../ports/SessionRetentionMaintenancePort';

const DEFAULT_BATCH_SIZE = 250;
const MAXIMUM_BATCH_SIZE = 500;
const MAXIMUM_ROUNDS = 20;
const MINIMUM_RETENTION_MS = 86_400_000;

export type SessionRetentionCleanupResult = Readonly<{
    customerSessions: number;
    operatorSessions: number;
    selectionContexts: number;
}>;

/**
 * Removes sessions that ended at least `retentionMs` ago (revoked, or idle-expired, which can no longer be
 * revived) with their refresh families, credentials and evidence, and finished customer-selection contexts.
 * Each pass removes bounded batches in separate short transactions and repeats while a batch came back full, up
 * to a fixed number of rounds, so a backlog drains over a few cycles without holding the writer. Housekeeping
 * only: it never touches audit or outbox evidence and records no audit event of its own.
 */
export class SessionRetentionCleanupService {
    constructor(
        private readonly maintenance: SessionRetentionMaintenancePort,
        private readonly clock: ClockPort,
        private readonly retentionMs: number,
        private readonly batchSize = DEFAULT_BATCH_SIZE
    ) {
        if (!Number.isSafeInteger(retentionMs) || retentionMs < MINIMUM_RETENTION_MS) {
            throw new RangeError('Session retention is invalid.');
        }

        if (!Number.isSafeInteger(batchSize) || batchSize < 1 || batchSize > MAXIMUM_BATCH_SIZE) {
            throw new RangeError('Session cleanup batch size is invalid.');
        }
    }

    async runOnce(): Promise<SessionRetentionCleanupResult> {
        const nowMs = this.clock.now() * 1_000;
        const notAfterMs = nowMs - this.retentionMs;

        if (!Number.isSafeInteger(nowMs) || notAfterMs < 0) {
            return Object.freeze({ customerSessions: 0, operatorSessions: 0, selectionContexts: 0 });
        }

        return Object.freeze({
            customerSessions: this.drain(limit => this.maintenance.purgeEndedCustomerSessions(notAfterMs, limit)),
            operatorSessions: this.drain(limit => this.maintenance.purgeEndedOperatorSessions(notAfterMs, limit)),
            selectionContexts: this.drain(limit => this.maintenance.purgeFinishedSelectionContexts(notAfterMs, limit)),
        });
    }

    private drain(purge: (limit: number) => number): number {
        let total = 0;

        for (let round = 0; round < MAXIMUM_ROUNDS; round += 1) {
            const removed = purge(this.batchSize);

            total += removed;

            if (removed < this.batchSize) {
                break;
            }
        }

        return total;
    }
}
