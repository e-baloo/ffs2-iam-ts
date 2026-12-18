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
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { OrganizationSnapshot, OrganizationSnapshotSourcePort } from '../ports/OrganizationSnapshotSourcePort';
import type { OrganizationSyncOutcome } from '../ports/OrganizationSyncRepositoryPort';
import type { UuidV7Port } from '../ports/UuidV7Port';
import type { ApplyOrganizationEventCommand, OrganizationEventResult } from './ApplyOrganizationEventService';

export type OrganizationResyncResult = Readonly<{
    status: OrganizationSyncOutcome;
    sourceId: string;
    /** Absent when the source could not announce one. */
    watermark?: number;
    customers: number;
    tenants: number;
    /** Per applied result, over customers and tenants together. */
    results: Readonly<Record<OrganizationEventResult, number>>;
    /** Projected, not-deleted entities the snapshot did not mention: counted, never changed. */
    absentCustomers: number;
    absentTenants: number;
}>;

type EventApplier = Readonly<{
    execute(
        command: ApplyOrganizationEventCommand
    ): { status: 'completed'; value: { result: OrganizationEventResult } } | { status: 'denied' };
}>;

const PAGE_SIZE = 100;
const SOURCE_ID = /^[a-z0-9][a-z0-9-]{0,23}$/;

/** Raised inside the run when the source cannot be read, to tell that apart from a rejected event. */
class SourceUnavailable extends Error {}
class SnapshotRejected extends Error {}

/**
 * Applies one complete Organization snapshot to the local projection and moves the source's checkpoint (ADR-097).
 * Each customer, then each tenant, is applied as an ordinary source event at the snapshot's watermark through
 * `ApplyOrganizationEventService`, so the projection rules, the audit and the quarantine are inherited and none is
 * added: only a newer revision changes anything, tombstones are never revived, and no User, membership or role is
 * created. The checkpoint, the absent-entity count and the run trace commit together in one transaction after the
 * last page; any failure before that leaves the checkpoint where it was, so a rerun converges (every event is its
 * own transaction and the revision fence makes the repeats no-ops).
 *
 * Refused or short-circuited without reading anything: a snapshot older than the checkpoint (`stale-snapshot`) and
 * one at the checkpoint (`already-applied`). An unreadable source (`source-unavailable`) leaves the existing
 * projection serving as it is. **An entity absent from a snapshot is never changed**: only an explicit `deleted`
 * status removes access, so a truncated or late snapshot cannot revoke anything; the absent ones are only counted.
 */
export class ResyncOrganizationProjectionService {
    constructor(
        private readonly source: OrganizationSnapshotSourcePort,
        private readonly applier: EventApplier,
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly uuidV7: UuidV7Port
    ) {
        if (typeof source.sourceId !== 'string' || !SOURCE_ID.test(source.sourceId)) {
            throw new RangeError('Organization snapshot source id is invalid.');
        }
    }

    async run(): Promise<OrganizationResyncResult> {
        const startedAtMs = this.nowMs();
        const results = emptyResults();
        const counts = { customers: 0, tenants: 0 };
        let snapshot: OrganizationSnapshot;

        try {
            snapshot = await this.source.openSnapshot();
        } catch {
            return this.finish('source-unavailable', undefined, counts, results, startedAtMs);
        }

        const watermark = snapshot?.watermark;

        if (!Number.isSafeInteger(watermark) || watermark < 0) {
            return this.finish('failed', undefined, counts, results, startedAtMs);
        }

        const checkpoint = this.unitOfWork.runInTransaction(transaction =>
            transaction.organizationSync.findCheckpoint(this.source.sourceId)
        );

        if (checkpoint !== undefined && watermark < checkpoint.watermark) {
            return this.finish('stale-snapshot', watermark, counts, results, startedAtMs);
        }

        if (checkpoint !== undefined && watermark === checkpoint.watermark) {
            return this.finish('already-applied', watermark, counts, results, startedAtMs);
        }

        try {
            await this.applySnapshot(snapshot, watermark, counts, results);
        } catch (error) {
            return this.finish(
                error instanceof SourceUnavailable ? 'source-unavailable' : 'failed',
                watermark,
                counts,
                results,
                startedAtMs
            );
        }

        return this.finish('completed', watermark, counts, results, startedAtMs);
    }

    private async applySnapshot(
        snapshot: OrganizationSnapshot,
        watermark: number,
        counts: { customers: number; tenants: number },
        results: Record<OrganizationEventResult, number>
    ): Promise<void> {
        const customerIds = [];

        // Customers first, so that no tenant of the snapshot needs the quarantine.
        for await (const customer of pages(request => snapshot.listCustomers(request))) {
            customerIds.push(customer.id);
            counts.customers += 1;
            this.apply(results, {
                eventId: this.eventId(watermark, 'c', customer.id),
                entity: 'customer',
                customerId: customer.id,
                sourceRevision: watermark,
                status: customer.status,
                label: customer.label,
            });
        }

        for (const customerId of customerIds) {
            for await (const tenant of pages(request => snapshot.listTenants(customerId, request))) {
                counts.tenants += 1;
                this.apply(results, {
                    eventId: this.eventId(watermark, 't', customerId, tenant.slug),
                    entity: 'tenant',
                    customerId,
                    tenantId: tenant.slug,
                    sourceRevision: watermark,
                    status: tenant.status,
                    label: tenant.label,
                });
            }
        }
    }

    private apply(results: Record<OrganizationEventResult, number>, event: Record<string, unknown>): void {
        const outcome = this.applier.execute({ event });

        if (outcome.status !== 'completed') {
            throw new SnapshotRejected('Organization snapshot event was rejected.');
        }

        results[outcome.value.result] += 1;
    }

    private finish(
        status: OrganizationSyncOutcome,
        watermark: number | undefined,
        counts: { customers: number; tenants: number },
        results: Record<OrganizationEventResult, number>,
        startedAtMs: number
    ): OrganizationResyncResult {
        const finishedAtMs = Math.max(this.nowMs(), startedAtMs);
        let absent = { customers: 0, tenants: 0 };
        const record = (transaction: Parameters<Parameters<IamUnitOfWorkPort['runInTransaction']>[0]>[0]) => {
            if (status === 'completed') {
                transaction.organizationSync.advanceCheckpoint({
                    sourceId: this.source.sourceId,
                    watermark: watermark!,
                    completedAtMs: finishedAtMs,
                });
                absent = transaction.organizationSync.countEntitiesBelowRevision(watermark!);
            }

            transaction.organizationSync.recordRun({
                runId: this.uuidV7.generate(),
                sourceId: this.source.sourceId,
                ...(watermark === undefined ? {} : { watermark }),
                outcome: status,
                customers: counts.customers,
                tenants: counts.tenants,
                absentCustomers: absent.customers,
                absentTenants: absent.tenants,
                startedAtMs,
                finishedAtMs,
            });
        };

        if (status === 'completed') {
            // The checkpoint is the point of the run: a failure to store it must surface, not be swallowed.
            this.unitOfWork.runInTransaction(record);
        } else {
            try {
                this.unitOfWork.runInTransaction(record);
            } catch {
                // The trace is best effort for a refused or failed run: it must not mask the outcome.
            }
        }

        return Object.freeze({
            status,
            sourceId: this.source.sourceId,
            ...(watermark === undefined ? {} : { watermark }),
            customers: counts.customers,
            tenants: counts.tenants,
            results: Object.freeze({ ...results }),
            absentCustomers: absent.customers,
            absentTenants: absent.tenants,
        });
    }

    private eventId(watermark: number, kind: 'c' | 't', ...parts: readonly string[]): string {
        return [this.source.sourceId, `r${watermark}`, kind, ...parts].join('-');
    }

    private nowMs(): number {
        const nowMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
            throw new RangeError('Organization resync clock value is invalid.');
        }

        return nowMs;
    }
}

const emptyResults = (): Record<OrganizationEventResult, number> => ({
    created: 0,
    'status-changed': 0,
    updated: 0,
    stale: 0,
    tombstoned: 0,
    quarantined: 0,
});

async function* pages<TItem>(
    read: (request: { page: number; pageSize: number }) => Promise<{
        items: readonly TItem[];
        pagination: { totalPages: number };
    }>
): AsyncGenerator<TItem> {
    for (let page = 1; ; page += 1) {
        let result;

        try {
            result = await read({ page, pageSize: PAGE_SIZE });
        } catch {
            throw new SourceUnavailable('Organization snapshot source could not be read.');
        }

        yield* result.items;

        if (page >= result.pagination.totalPages) {
            return;
        }
    }
}
