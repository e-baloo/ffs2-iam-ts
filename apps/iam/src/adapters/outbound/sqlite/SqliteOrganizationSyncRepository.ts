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
import {
    ORGANIZATION_SYNC_RUN_RETENTION,
    type OrganizationSyncCheckpoint,
    type OrganizationSyncOutcome,
    type OrganizationSyncRepositoryPort,
    type OrganizationSyncRunRecord,
} from '../../../application/ports/OrganizationSyncRepositoryPort';

type RunRow = {
    readonly run_id: string;
    readonly source_id: string;
    readonly watermark: number | null;
    readonly outcome: OrganizationSyncOutcome;
    readonly customers: number;
    readonly tenants: number;
    readonly absent_customers: number;
    readonly absent_tenants: number;
    readonly started_at_ms: number;
    readonly finished_at_ms: number;
};

/** Persists the Organization synchronization checkpoint and run trace inside the caller's IAM transaction. */
export class SqliteOrganizationSyncRepository implements OrganizationSyncRepositoryPort {
    constructor(private readonly connection: Database.Database) {}

    findCheckpoint(sourceId: string): OrganizationSyncCheckpoint | undefined {
        const row = this.connection
            .prepare('SELECT source_id, watermark, completed_at_ms FROM organization_sync_checkpoints WHERE source_id = ?')
            .get(sourceId) as { source_id: string; watermark: number; completed_at_ms: number } | undefined;

        return row === undefined
            ? undefined
            : Object.freeze({ sourceId: row.source_id, watermark: row.watermark, completedAtMs: row.completed_at_ms });
    }

    advanceCheckpoint(input: OrganizationSyncCheckpoint): void {
        const result = this.connection
            .prepare(
                `INSERT INTO organization_sync_checkpoints (source_id, watermark, completed_at_ms)
                 VALUES (@sourceId, @watermark, @completedAtMs)
                 ON CONFLICT (source_id) DO UPDATE SET
                     watermark = excluded.watermark,
                     completed_at_ms = excluded.completed_at_ms
                 WHERE excluded.watermark >= organization_sync_checkpoints.watermark`
            )
            .run(input);

        if (result.changes !== 1) {
            throw new RangeError('Organization sync checkpoint cannot move backwards.');
        }
    }

    recordRun(run: OrganizationSyncRunRecord): void {
        this.connection
            .prepare(
                `INSERT INTO organization_sync_runs (
                     run_id, source_id, watermark, outcome, customers, tenants,
                     absent_customers, absent_tenants, started_at_ms, finished_at_ms
                 ) VALUES (
                     @runId, @sourceId, @watermark, @outcome, @customers, @tenants,
                     @absentCustomers, @absentTenants, @startedAtMs, @finishedAtMs
                 )`
            )
            .run({ ...run, watermark: run.watermark ?? null });
        this.connection
            .prepare(
                `DELETE FROM organization_sync_runs
                 WHERE source_id = @sourceId AND run_id NOT IN (
                     SELECT run_id FROM organization_sync_runs WHERE source_id = @sourceId
                     ORDER BY finished_at_ms DESC, run_id DESC LIMIT @retention
                 )`
            )
            .run({ sourceId: run.sourceId, retention: ORGANIZATION_SYNC_RUN_RETENTION });
    }

    listRuns(sourceId: string, limit: number): readonly OrganizationSyncRunRecord[] {
        const rows = this.connection
            .prepare(
                `SELECT run_id, source_id, watermark, outcome, customers, tenants, absent_customers, absent_tenants,
                        started_at_ms, finished_at_ms
                 FROM organization_sync_runs WHERE source_id = ? ORDER BY finished_at_ms DESC, run_id DESC LIMIT ?`
            )
            .all(sourceId, limit) as readonly RunRow[];

        return Object.freeze(
            rows.map(row =>
                Object.freeze({
                    runId: row.run_id,
                    sourceId: row.source_id,
                    ...(row.watermark === null ? {} : { watermark: row.watermark }),
                    outcome: row.outcome,
                    customers: row.customers,
                    tenants: row.tenants,
                    absentCustomers: row.absent_customers,
                    absentTenants: row.absent_tenants,
                    startedAtMs: row.started_at_ms,
                    finishedAtMs: row.finished_at_ms,
                })
            )
        );
    }

    countEntitiesBelowRevision(watermark: number): Readonly<{ customers: number; tenants: number }> {
        const count = (table: 'customer_refs' | 'tenant_refs'): number =>
            (
                this.connection
                    .prepare(`SELECT count(*) AS count FROM ${table} WHERE status <> 'deleted' AND source_revision < ?`)
                    .get(watermark) as { count: number }
            ).count;

        return Object.freeze({ customers: count('customer_refs'), tenants: count('tenant_refs') });
    }
}
