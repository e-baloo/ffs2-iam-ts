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

import type { OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { ConsecutiveFailureTracker } from './ConsecutiveFailureTracker';
import type { AuditRetentionCleanupResult } from '../../../application/maintenance/AuditRetentionCleanupService';

/**
 * In-process, non-overlapping timer around one audit-retention pass: the next pass is armed only after the
 * previous one settles, a failure never stops the loop, and the timer never keeps the process alive. When a lease
 * is given, a pass runs only if this worker wins it, so several workers sharing the database run one pass per
 * interval. It logs counts only and only when a pass deleted something or failed.
 */
export class AuditRetentionCleanupScheduler implements OnModuleInit, OnModuleDestroy {
    private timer: NodeJS.Timeout | undefined;
    private running: Promise<void> | undefined;
    private stopped = true;
    private readonly cycles = new ConsecutiveFailureTracker();

    constructor(
        private readonly cleanup: Readonly<{ drain(): Promise<AuditRetentionCleanupResult> }>,
        private readonly intervalMs: number,
        private readonly write: (line: string) => void = line => process.stderr.write(`${line}\n`),
        private readonly lease?: Readonly<{ tryAcquire(): boolean }>
    ) {
        if (!Number.isSafeInteger(intervalMs) || intervalMs < 1) {
            throw new RangeError('Audit retention cleanup interval is invalid.');
        }
    }

    /** False after three failed cycles in a row, until a cycle succeeds again (readiness, ADR-102). */
    get healthy(): boolean {
        return this.cycles.healthy;
    }

    onModuleInit(): void {
        this.stopped = false;
        this.arm();
    }

    async onModuleDestroy(): Promise<void> {
        this.stopped = true;
        clearTimeout(this.timer);
        this.timer = undefined;
        await this.running;
    }

    private arm(): void {
        if (this.stopped) {
            return;
        }

        this.timer = setTimeout(() => {
            this.timer = undefined;
            this.running = this.cycle().finally(() => {
                this.running = undefined;
                this.arm();
            });
        }, this.intervalMs);
        this.timer.unref();
    }

    private async cycle(): Promise<void> {
        try {
            if (this.lease !== undefined && !this.lease.tryAcquire()) {
                return;
            }

            const result = await this.cleanup.drain();
            this.cycles.recordSuccess();

            if (result.deleted > 0) {
                this.log({ type: 'audit-retention-cleaned', scanned: result.scanned, eligible: result.eligible, deleted: result.deleted });
            }
        } catch {
            this.cycles.recordFailure();
            this.log({ type: 'audit-retention-cleanup-failed' });
        }
    }

    private log(fields: Record<string, unknown>): void {
        try {
            this.write(JSON.stringify({ component: 'iam', ...fields }));
        } catch {
            // Diagnostics are best effort and must never break the loop.
        }
    }
}
