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

/**
 * Cross-process mutual exclusion for periodic maintenance, backed by the same database every worker shares (an
 * in-process cache cannot coordinate processes). `tryAcquire` is atomic: it grants the lease when nobody holds it,
 * when the previous lease expired, or when the caller already owns it (a renewal). Leases are never released; they
 * simply expire, so a task runs at most once per lease term across all workers.
 */
export type MaintenanceLeasePort = {
    tryAcquire(task: string, owner: string, nowMs: number, ttlMs: number): boolean;
};
