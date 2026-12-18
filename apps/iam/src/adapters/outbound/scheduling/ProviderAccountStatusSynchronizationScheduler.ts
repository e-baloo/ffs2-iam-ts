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
import type { ProviderAccountStatusSynchronizationResult } from '../../../application/maintenance/SynchronizeProviderAccountStatusService';

/**
 * In-process, non-overlapping timer around one synchronization cycle: the next cycle is armed only after the
 * previous one settles, a failure never stops the loop, and the timer never keeps the process alive. It logs
 * counts only (no User, subject, or provider detail) and only when a cycle did something or failed.
 */
export class ProviderAccountStatusSynchronizationScheduler implements OnModuleInit, OnModuleDestroy {
    private timer: NodeJS.Timeout | undefined;
    private running: Promise<void> | undefined;
    private stopped = true;
    private readonly cycles = new ConsecutiveFailureTracker();

    constructor(
        private readonly synchronization: Readonly<{ runOnce(): Promise<ProviderAccountStatusSynchronizationResult> }>,
        private readonly intervalMs: number,
        private readonly write: (line: string) => void = line => process.stderr.write(`${line}\n`)
    ) {
        if (!Number.isSafeInteger(intervalMs) || intervalMs < 1) {
            throw new RangeError('Provider account status synchronization interval is invalid.');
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
            const result = await this.synchronization.runOnce();
            this.cycles.recordSuccess();

            if (result.suspended > 0 || result.deferred > 0 || result.stale > 0) {
                this.log({ type: 'provider-account-status-synchronized', ...result });
            }
        } catch {
            this.cycles.recordFailure();
            this.log({ type: 'provider-account-status-synchronization-failed' });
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
