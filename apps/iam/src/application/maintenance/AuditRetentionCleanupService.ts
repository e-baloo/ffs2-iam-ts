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

export interface AuditRetentionCleanupResult {
    readonly scanned: number;
    readonly eligible: number;
    readonly deleted: number;
}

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
}
