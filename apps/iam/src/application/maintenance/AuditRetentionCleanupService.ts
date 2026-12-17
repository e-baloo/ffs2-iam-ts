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

import { resolveAuditRetention } from '../configuration/DurationConfiguration';
import type { AuditRetentionMaintenancePort } from '../ports/AuditRetentionMaintenancePort';
import type { ClockPort } from '../ports/ClockPort';
import type { CustomerConfigPort } from '../ports/CustomerConfigPort';
import type { DurationParserPort } from '../ports/DurationParserPort';
import { isDurationElapsed } from '../../domain/durations';

const MINIMUM_RETENTION_MS = 86_400_000;
const DEFAULT_CLEANUP_BATCH_SIZE = 250;
const MAXIMUM_CLEANUP_BATCH_SIZE = 500;
const MAXIMUM_DRAIN_ROUNDS = 20;

export type AuditRetentionCleanupResult = {
    readonly scanned: number;
    readonly eligible: number;
    readonly deleted: number;
};

/** Applies one global bc-audit retention value; publication state is rechecked by the adapter on delete. */
export class AuditRetentionCleanupService {
    constructor(
        private readonly config: CustomerConfigPort,
        private readonly durationParser: DurationParserPort,
        private readonly maintenance: AuditRetentionMaintenancePort,
        private readonly clock: ClockPort,
        private readonly batchSize = DEFAULT_CLEANUP_BATCH_SIZE
    ) {
        if (!Number.isSafeInteger(batchSize) || batchSize < 1 || batchSize > MAXIMUM_CLEANUP_BATCH_SIZE) {
            throw new RangeError('Audit retention cleanup batch size is invalid.');
        }
    }

    async runOnce(): Promise<AuditRetentionCleanupResult> {
        const now = this.clock.now();
        const retention = await resolveAuditRetention(this.config, this.durationParser, now);
        const nowMs = now * 1_000;
        const notAfterMs = Math.max(0, nowMs - MINIMUM_RETENTION_MS);
        const candidates = this.maintenance.listPublishedCandidates(notAfterMs, this.batchSize);
        const eligibleEventIds = candidates
            .filter(candidate => isDurationElapsed(candidate.occurredAtMs, retention.duration, nowMs))
            .map(candidate => candidate.eventId);
        const deleted =
            eligibleEventIds.length === 0 ? 0 : this.maintenance.deletePublishedEvidence(eligibleEventIds);

        return Object.freeze({ scanned: candidates.length, eligible: eligibleEventIds.length, deleted });
    }

    /**
     * Repeats `runOnce` while a batch came back full of eligible evidence, up to a fixed number of rounds, so a
     * backlog drains over a few passes without one unbounded transaction. Counts are summed.
     */
    async drain(): Promise<AuditRetentionCleanupResult> {
        let scanned = 0;
        let eligible = 0;
        let deleted = 0;

        for (let round = 0; round < MAXIMUM_DRAIN_ROUNDS; round += 1) {
            const result = await this.runOnce();

            scanned += result.scanned;
            eligible += result.eligible;
            deleted += result.deleted;

            if (result.eligible < this.batchSize || result.deleted === 0) {
                break;
            }
        }

        return Object.freeze({ scanned, eligible, deleted });
    }
}
