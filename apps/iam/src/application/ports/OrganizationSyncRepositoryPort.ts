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

export type OrganizationSyncOutcome =
    /** Every page of a snapshot newer than the checkpoint was applied and the checkpoint advanced. */
    | 'completed'
    /** The snapshot is at the checkpoint's watermark: nothing to read or apply. */
    | 'already-applied'
    /** The snapshot is older than the checkpoint and was refused untouched. */
    | 'stale-snapshot'
    /** The source could not be read; the projection is unchanged or partially advanced, never the checkpoint. */
    | 'source-unavailable'
    /** An event of the snapshot was rejected or the snapshot was malformed; the checkpoint did not advance. */
    | 'failed';

export type OrganizationSyncCheckpoint = Readonly<{ sourceId: string; watermark: number; completedAtMs: number }>;

export type OrganizationSyncRunRecord = Readonly<{
    runId: string;
    sourceId: string;
    /** Absent when the source could not even announce its watermark. */
    watermark?: number;
    outcome: OrganizationSyncOutcome;
    customers: number;
    tenants: number;
    /** Projected, not-deleted entities that the snapshot did not mention (never changed by the run). */
    absentCustomers: number;
    absentTenants: number;
    startedAtMs: number;
    finishedAtMs: number;
}>;

/** How many run rows are kept per source; older ones are removed when a run is recorded. */
export const ORGANIZATION_SYNC_RUN_RETENTION = 100;

/** Transaction-scoped synchronization state of the Organization projection. */
export type OrganizationSyncRepositoryPort = {
    findCheckpoint(sourceId: string): OrganizationSyncCheckpoint | undefined;
    /** Moves the checkpoint forward; throws when the watermark is lower than the stored one (it never moves back). */
    advanceCheckpoint(input: OrganizationSyncCheckpoint): void;
    recordRun(run: OrganizationSyncRunRecord): void;
    /** Newest runs first. */
    listRuns(sourceId: string, limit: number): readonly OrganizationSyncRunRecord[];
    /**
     * Projected customers and tenants that are not deleted and whose stored revision is below the watermark: after a
     * complete snapshot applied at that watermark, these are the entities the snapshot did not mention.
     */
    countEntitiesBelowRevision(watermark: number): Readonly<{ customers: number; tenants: number }>;
};
