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
import type { MaintenanceLeasePort } from '../ports/MaintenanceLeasePort';

/**
 * Gate for one periodic task of one worker: `tryAcquire` is true when this worker may run the task now. The lease
 * term equals the task interval, so across all workers on the shared database the task runs about once per
 * interval; a lost race or an unavailable store simply skips the cycle (the next interval retries).
 */
export class MaintenanceLease {
    constructor(
        private readonly leases: MaintenanceLeasePort,
        private readonly clock: ClockPort,
        private readonly task: string,
        private readonly owner: string,
        private readonly ttlMs: number
    ) {
        if (!Number.isSafeInteger(ttlMs) || ttlMs < 1) {
            throw new RangeError('Maintenance lease term is invalid.');
        }
    }

    tryAcquire(): boolean {
        try {
            return this.leases.tryAcquire(this.task, this.owner, this.clock.now() * 1_000, this.ttlMs);
        } catch {
            return false;
        }
    }
}
