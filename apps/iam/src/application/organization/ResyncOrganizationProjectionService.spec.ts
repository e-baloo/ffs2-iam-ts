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

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { CatalogOrganizationAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogOrganizationAuditEventFactoryAdapter';
import {
    FAKE_ORGANIZATION_SNAPSHOT_REVISION,
    FakeOrganizationAdapter,
    type FakeOrganizationDataset,
} from '../../adapters/outbound/fake/FakeOrganizationAdapter';
import { FakeOrganizationSnapshotSourceAdapter } from '../../adapters/outbound/fake/FakeOrganizationSnapshotSourceAdapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations/Duration';
import { parseCustomerId, parseTenantId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import type { OrganizationSnapshotSourcePort } from '../ports/OrganizationSnapshotSourcePort';
import { ApplyOrganizationEventService } from './ApplyOrganizationEventService';
import { ResyncOrganizationProjectionService } from './ResyncOrganizationProjectionService';

const ALPHA = parseCustomerId('1000000001');
const BETA = parseCustomerId('1000000002');

describe('ResyncOrganizationProjectionService', () => {
    it('seeds the default fake snapshot as ordinary status applications, advances the checkpoint, and creates nothing else', async () => {
        await withFixture(async f => {
            const result = await f.resync(f.fake(new FakeOrganizationAdapter(), FAKE_ORGANIZATION_SNAPSHOT_REVISION));

            expect(result).toEqual({
                status: 'completed',
                sourceId: 'fake-organization',
                watermark: 1,
                customers: 2,
                tenants: 4,
                results: { created: 6, 'status-changed': 0, updated: 0, stale: 0, tombstoned: 0, quarantined: 0 },
                absentCustomers: 0,
                absentTenants: 0,
            });
            expect(f.customers()).toEqual([
                { customer_id: ALPHA, label: 'Customer Alpha', status: 'active', source_revision: 1 },
                { customer_id: BETA, label: 'Customer Beta', status: 'active', source_revision: 1 },
            ]);
            expect(f.count('tenant_refs')).toBe(4);
            expect(f.audit().map(event => event.action)).toEqual([
                ...Array(2).fill('organization.customer.status_applied'),
                ...Array(4).fill('organization.tenant.status_applied'),
            ]);
            expect(f.audit()[0]).toMatchObject({
                origin: 'organization-consumer',
                correlationId: `fake-organization-r1-c-${ALPHA}`,
            });
            expect(f.checkpoint()).toEqual({ source_id: 'fake-organization', watermark: 1, completed_at_ms: 5_000_000 });
            expect(f.runs()).toEqual([
                expect.objectContaining({ outcome: 'completed', watermark: 1, customers: 2, tenants: 4, absent_customers: 0, absent_tenants: 0 }),
            ]);
            // No User, membership, role assignment, session or provider approval comes with the records.
            for (const table of ['users', 'customer_memberships', 'tenant_memberships', 'user_role_assignments', 'sessions']) {
                expect(f.count(table), table).toBe(0);
            }
        });
    });

    it('is already applied on every restart at the same watermark: nothing is read, changed or audited again', async () => {
        await withFixture(async f => {
            await f.resync(f.fake(new FakeOrganizationAdapter(), 1));
            const auditCount = f.audit().length;
            const again = await f.resync(f.fake(new FakeOrganizationAdapter(), 1));

            expect(again).toMatchObject({ status: 'already-applied', watermark: 1, customers: 0, tenants: 0 });
            expect(f.audit()).toHaveLength(auditCount);
            expect(f.runs().map(run => run.outcome)).toEqual(['already-applied', 'completed']);
        });
    });

    it('applies a higher watermark, audits only the real transitions, and refuses an older snapshot untouched', async () => {
        await withFixture(async f => {
            await f.resync(f.fake(new FakeOrganizationAdapter(), 1));
            const next = dataset({ alphaStatus: 'suspended', parisLabel: 'Paris Centre' });
            const result = await f.resync(f.fake(new FakeOrganizationAdapter(next), 2));

            expect(result.status).toBe('completed');
            expect(result.results).toMatchObject({ 'status-changed': 1, updated: 5 });
            expect(f.customers()[0]).toMatchObject({ status: 'suspended', source_revision: 2 });
            expect(f.audit().filter(event => event.sourceRevision === 2)).toHaveLength(1);
            expect(f.checkpoint()).toMatchObject({ watermark: 2 });

            const replay = await f.resync(f.fake(new FakeOrganizationAdapter(), 1));

            expect(replay).toMatchObject({ status: 'stale-snapshot', watermark: 1, customers: 0 });
            expect(f.customers()[0]).toMatchObject({ status: 'suspended', source_revision: 2 });
            expect(f.checkpoint()).toMatchObject({ watermark: 2 });
        });
    });

    it('never removes an entity that a newer snapshot no longer mentions: it only counts it', async () => {
        await withFixture(async f => {
            await f.resync(f.fake(new FakeOrganizationAdapter(), 1));
            const auditCount = f.audit().length;
            const truncated = await f.resync(
                f.fake(
                    new FakeOrganizationAdapter({
                        customers: [{ id: ALPHA, label: 'Customer Alpha', status: 'active' }],
                        tenants: [
                            { customer_id: ALPHA, slug: parseTenantId('paris'), label: 'Paris', status: 'active' },
                        ],
                    }),
                    2
                )
            );

            expect(truncated).toMatchObject({ status: 'completed', customers: 1, tenants: 1, absentCustomers: 1, absentTenants: 3 });
            // Beta and the three other tenants keep their stored status and revision, and nothing is audited for them.
            expect(f.customers()).toEqual([
                { customer_id: ALPHA, label: 'Customer Alpha', status: 'active', source_revision: 2 },
                { customer_id: BETA, label: 'Customer Beta', status: 'active', source_revision: 1 },
            ]);
            expect(f.count('tenant_refs')).toBe(4);
            expect(f.audit()).toHaveLength(auditCount);
            expect(f.runs()[0]).toMatchObject({ absent_customers: 1, absent_tenants: 3 });
        });
    });

    it('upgrades a database seeded before the checkpoint existed: the same revision is a no-op that records the checkpoint', async () => {
        await withFixture(async f => {
            await f.resync(f.fake(new FakeOrganizationAdapter(), 1));
            f.writer.connectionForInfrastructure.prepare('DELETE FROM organization_sync_checkpoints').run();

            const result = await f.resync(f.fake(new FakeOrganizationAdapter(), 1));

            expect(result).toMatchObject({ status: 'completed', results: { stale: 6, created: 0 } });
            expect(f.checkpoint()).toMatchObject({ watermark: 1 });
        });
    });

    it('never revives a deleted customer, whatever the snapshot says', async () => {
        await withFixture(async f => {
            await f.resync(f.fake(new FakeOrganizationAdapter(dataset({ alphaStatus: 'deleted' })), 1));
            const result = await f.resync(f.fake(new FakeOrganizationAdapter(), 2));

            expect(f.customers()[0]).toMatchObject({ status: 'deleted', source_revision: 1 });
            // Only the deleted customer is a tombstone; its tenants are separate rows that the snapshot still updates.
            expect(result.results).toMatchObject({ tombstoned: 1, updated: 5 });
            expect(result.absentCustomers).toBe(0);
        });
    });

    it('reads every page of a directory larger than one page', async () => {
        await withFixture(async f => {
            const tenants = Array.from({ length: 230 }, (_, index) => ({
                customer_id: ALPHA,
                slug: parseTenantId(`site-${index.toString().padStart(3, '0')}`),
                label: `Site ${index}`,
                status: 'active' as const,
            }));
            const result = await f.resync(
                f.fake(new FakeOrganizationAdapter({ customers: [{ id: ALPHA, label: 'Alpha', status: 'active' }], tenants }), 1)
            );

            expect(result).toMatchObject({ status: 'completed', customers: 1, tenants: 230, results: { created: 231 } });
            expect(f.count('tenant_refs')).toBe(230);
        });
    });

    it('fails without moving the checkpoint when an event is rejected, so a rerun at the same watermark converges', async () => {
        await withFixture(async f => {
            const broken = new FakeOrganizationAdapter({
                customers: [
                    { id: ALPHA, label: 'Alpha', status: 'active' },
                    { id: BETA, label: '', status: 'active' },
                ],
                tenants: [],
            });
            const failed = await f.resync(f.fake(broken, 1));

            expect(failed).toMatchObject({ status: 'failed', watermark: 1, customers: 2 });
            expect(f.customers().map(row => row.customer_id)).toEqual([ALPHA]);
            expect(f.checkpoint()).toBeUndefined();
            expect(f.runs()).toEqual([expect.objectContaining({ outcome: 'failed', watermark: 1 })]);

            const fixed = await f.resync(f.fake(new FakeOrganizationAdapter(), 1));

            expect(fixed).toMatchObject({ status: 'completed', results: { created: 5, stale: 1 } });
            expect(f.checkpoint()).toMatchObject({ watermark: 1 });
        });
    });

    it('keeps the projection serving and the checkpoint in place when the source cannot be read', async () => {
        await withFixture(async f => {
            await f.resync(f.fake(new FakeOrganizationAdapter(), 1));
            const auditCount = f.audit().length;
            const down: OrganizationSnapshotSourcePort = {
                sourceId: 'fake-organization',
                openSnapshot: async () => {
                    throw new Error('connection refused');
                },
            };

            expect(await f.resync(down)).toMatchObject({ status: 'source-unavailable', customers: 0 });

            // A source that fails halfway: the first page applied stays, the checkpoint does not move.
            const flaky: OrganizationSnapshotSourcePort = {
                sourceId: 'fake-organization',
                openSnapshot: async () => ({
                    watermark: 2,
                    listCustomers: async () => ({
                        items: [{ id: ALPHA, label: 'Customer Alpha', status: 'suspended' as const }],
                        pagination: { page: 1, pageSize: 100, totalItems: 1, totalPages: 1 },
                    }),
                    listTenants: async () => {
                        throw new Error('timeout');
                    },
                }),
            };

            expect(await f.resync(flaky)).toMatchObject({ status: 'source-unavailable', watermark: 2, customers: 1, tenants: 0 });
            expect(f.checkpoint()).toMatchObject({ watermark: 1 });
            expect(f.customers()[0]).toMatchObject({ status: 'suspended', source_revision: 2 });
            expect(f.audit()).toHaveLength(auditCount + 1);
            expect(f.runs().map(run => run.outcome)).toEqual(['source-unavailable', 'source-unavailable', 'completed']);
        });
    });

    it('rejects a malformed watermark and an invalid source id', async () => {
        await withFixture(async f => {
            for (const watermark of [-1, 1.5, Number.NaN]) {
                const source: OrganizationSnapshotSourcePort = {
                    sourceId: 'fake-organization',
                    openSnapshot: async () => ({ watermark, listCustomers: async () => { throw new Error('unused'); }, listTenants: async () => { throw new Error('unused'); } }),
                };

                expect(await f.resync(source)).toMatchObject({ status: 'failed', customers: 0 });
            }

            expect(f.checkpoint()).toBeUndefined();
        });

        for (const sourceId of ['', 'Bad Id', 'UPPER', 'x'.repeat(25), '-start']) {
            expect(
                () =>
                    new ResyncOrganizationProjectionService(
                        { sourceId, openSnapshot: async () => { throw new Error('unused'); } },
                        { execute: () => ({ status: 'denied' }) },
                        undefined as never,
                        { now: () => parseUnixTimestampSeconds(1) },
                        { generate: () => parseUuidV7('018f47a2-7b3c-7def-8abc-000000000001') }
                    )
            ).toThrow(RangeError);
        }
    });

    it('keeps only the newest run traces of a source', async () => {
        await withFixture(async f => {
            for (let revision = 1; revision <= 105; revision += 1) {
                await f.resync(f.fake(new FakeOrganizationAdapter(), revision));
            }

            expect(f.count('organization_sync_runs')).toBe(100);
            expect(f.runs()[0]).toMatchObject({ watermark: 105 });
        });
    });
});

const dataset = (options: {
    alphaStatus?: 'active' | 'suspended' | 'deleted';
    parisLabel?: string;
}): FakeOrganizationDataset => ({
    customers: [
        { id: ALPHA, label: 'Customer Alpha', status: options.alphaStatus ?? 'active' },
        { id: BETA, label: 'Customer Beta', status: 'active' },
    ],
    tenants: [
        { customer_id: ALPHA, slug: parseTenantId('paris'), label: options.parisLabel ?? 'Paris', status: 'active' },
        { customer_id: ALPHA, slug: parseTenantId('lyon'), label: 'Lyon', status: 'active' },
        { customer_id: BETA, slug: parseTenantId('paris'), label: 'Paris', status: 'active' },
        { customer_id: BETA, slug: parseTenantId('marseille'), label: 'Marseille', status: 'active' },
    ],
});

type Fixture = ReturnType<typeof createFixture>;

const createFixture = (runtime: SqliteApplicationRuntime, writer: SqliteUnitOfWorkAdapter<undefined>) => {
    let counter = 0;
    const clock = { now: () => parseUnixTimestampSeconds(5_000) };
    const auditEvents = new CatalogOrganizationAuditEventFactoryAdapter({
        generate: () => parseUuidV7(`018f47a2-7b3c-7def-8abc-${(++counter).toString(16).padStart(12, '0')}`),
    });
    const applier = new ApplyOrganizationEventService(runtime, clock, auditEvents);
    let runCounter = 0;
    const uuidV7 = {
        generate: () => parseUuidV7(`018f47a3-7b3c-7def-8abc-${(++runCounter).toString(16).padStart(12, '0')}`),
    };
    const db = writer.connectionForInfrastructure;

    return {
        fake: (directory: FakeOrganizationAdapter, revision: number): OrganizationSnapshotSourcePort =>
            new FakeOrganizationSnapshotSourceAdapter(directory, revision),
        resync: (source: OrganizationSnapshotSourcePort) =>
            new ResyncOrganizationProjectionService(source, applier, runtime, clock, uuidV7).run(),
        writer,
        checkpoint: () =>
            db.prepare('SELECT source_id, watermark, completed_at_ms FROM organization_sync_checkpoints').get() as
                | { source_id: string; watermark: number; completed_at_ms: number }
                | undefined,
        runs: () =>
            db
                .prepare(
                    'SELECT outcome, watermark, customers, tenants, absent_customers, absent_tenants FROM organization_sync_runs ORDER BY finished_at_ms DESC, run_id DESC'
                )
                .all() as readonly Record<string, unknown>[],
        customers: () =>
            db
                .prepare('SELECT customer_id, label, status, source_revision FROM customer_refs ORDER BY customer_id')
                .all() as readonly {
                customer_id: string;
                label: string;
                status: string;
                source_revision: number;
            }[],
        count: (table: string) => (db.prepare(`SELECT count(*) AS count FROM ${table}`).get() as { count: number }).count,
        audit: (): readonly Record<string, unknown>[] =>
            (
                db.prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, rowid').all() as readonly {
                    payload_json: string;
                }[]
            ).map(row => JSON.parse(row.payload_json) as Record<string, unknown>),
    };
};

const withFixture = async (run: (fixture: Fixture) => Promise<void>): Promise<void> => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-organization-resync-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const writer = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        await run(createFixture(runtime, writer));
    } finally {
        writer.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
