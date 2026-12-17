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

import type Database from 'better-sqlite3';
import type { MaintenanceLeasePort } from '../../../application/ports/MaintenanceLeasePort';

type LeaseRow = { readonly owner: string; readonly expires_at_ms: number };

/** SQLite lease: one immediate transaction compares and swaps the row, so two processes can never both win. */
export class SqliteMaintenanceLeaseAdapter implements MaintenanceLeasePort {
    constructor(private readonly connection: Database.Database) {}

    tryAcquire(task: string, owner: string, nowMs: number, ttlMs: number): boolean {
        if (
            typeof task !== 'string' ||
            task.length === 0 ||
            task.length > 64 ||
            typeof owner !== 'string' ||
            owner.length === 0 ||
            owner.length > 128 ||
            !Number.isSafeInteger(nowMs) ||
            nowMs < 0 ||
            !Number.isSafeInteger(ttlMs) ||
            ttlMs < 1
        ) {
            throw new TypeError('Maintenance lease request is invalid.');
        }

        return this.connection
            .transaction((): boolean => {
                const row = this.connection
                    .prepare('SELECT owner, expires_at_ms FROM maintenance_leases WHERE task = ?')
                    .get(task) as LeaseRow | undefined;

                if (row !== undefined && row.owner !== owner && row.expires_at_ms > nowMs) {
                    return false;
                }

                this.connection
                    .prepare(
                        `INSERT INTO maintenance_leases (task, owner, acquired_at_ms, expires_at_ms) VALUES (?, ?, ?, ?)
                         ON CONFLICT (task) DO UPDATE SET owner = excluded.owner,
                             acquired_at_ms = excluded.acquired_at_ms, expires_at_ms = excluded.expires_at_ms`
                    )
                    .run(task, owner, nowMs, nowMs + ttlMs);

                return true;
            })
            .immediate();
    }
}
