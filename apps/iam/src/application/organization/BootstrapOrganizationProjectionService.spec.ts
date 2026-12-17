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
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations/Duration';
import { parseCustomerId, parseTenantId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import { ApplyOrganizationEventService } from './ApplyOrganizationEventService';
import { BootstrapOrganizationProjectionService } from './BootstrapOrganizationProjectionService';

const ALPHA = parseCustomerId('1000000001');
const BETA = parseCustomerId('1000000002');

describe('BootstrapOrganizationProjectionService', () => {
    it('seeds the default fake snapshot as ordinary status applications, and creates nothing else', async () => {
        await withFixture(async f => {
            const result = await f.bootstrap(new FakeOrganizationAdapter(), FAKE_ORGANIZATION_SNAPSHOT_REVISION);

            expect(result).toEqual({
                customers: 2,
                tenants: 4,
                results: { created: 6, 'status-changed': 0, updated: 0, stale: 0, tombstoned: 0, quarantined: 0 },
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
                correlationId: `fake-snapshot-r1-customer-${ALPHA}`,
            });
            // No User, membership, role assignment, session or provider approval comes with the records.
            for (const table of ['users', 'customer_memberships', 'tenant_memberships', 'user_role_assignments', 'sessions']) {
                expect(f.count(table), table).toBe(0);
            }
        });
    });

    it('is a no-op on every restart: nothing changes and no audit event is repeated', async () => {
        await withFixture(async f => {
            await f.bootstrap(new FakeOrganizationAdapter(), 1);
            const auditCount = f.audit().length;
            const again = await f.bootstrap(new FakeOrganizationAdapter(), 1);

            expect(again.results).toEqual({
                created: 0,
                'status-changed': 0,
                updated: 0,
                stale: 6,
                tombstoned: 0,
                quarantined: 0,
            });
            expect(f.audit()).toHaveLength(auditCount);
        });
    });

    it('applies a higher snapshot revision, audits only the real transitions, and never lets an older one overwrite it', async () => {
        await withFixture(async f => {
            await f.bootstrap(new FakeOrganizationAdapter(), 1);
            const next = dataset({ alphaStatus: 'suspended', parisLabel: 'Paris Centre' });
            const result = await f.bootstrap(new FakeOrganizationAdapter(next), 2);

            expect(result.results).toMatchObject({ 'status-changed': 1, updated: 5 });
            expect(f.customers()[0]).toMatchObject({ status: 'suspended', source_revision: 2 });
            expect(f.audit().filter(event => event.sourceRevision === 2)).toHaveLength(1);

            const replay = await f.bootstrap(new FakeOrganizationAdapter(), 1);

            expect(replay.results.stale).toBe(6);
            expect(f.customers()[0]).toMatchObject({ status: 'suspended', source_revision: 2 });
        });
    });

    it('never revives a deleted customer, whatever the snapshot says', async () => {
        await withFixture(async f => {
            await f.bootstrap(new FakeOrganizationAdapter(dataset({ alphaStatus: 'deleted' })), 1);
            const result = await f.bootstrap(new FakeOrganizationAdapter(), 2);

            expect(f.customers()[0]).toMatchObject({ status: 'deleted', source_revision: 1 });
            // Only the deleted customer is a tombstone; its tenants are separate rows that the snapshot still updates.
            expect(result.results).toMatchObject({ tombstoned: 1, updated: 5 });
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
            const result = await f.bootstrap(
                new FakeOrganizationAdapter({ customers: [{ id: ALPHA, label: 'Alpha', status: 'active' }], tenants }),
                1
            );

            expect(result).toMatchObject({ customers: 1, tenants: 230, results: { created: 231 } });
            expect(f.count('tenant_refs')).toBe(230);
        });
    });

    it('fails the whole bootstrap when an event is rejected, leaving what was applied in place so a rerun converges', async () => {
        await withFixture(async f => {
            const broken = new FakeOrganizationAdapter({
                customers: [
                    { id: ALPHA, label: 'Alpha', status: 'active' },
                    { id: BETA, label: '', status: 'active' },
                ],
                tenants: [],
            });

            await expect(f.bootstrap(broken, 1)).rejects.toThrow('Organization snapshot bootstrap event was rejected.');
            expect(f.customers().map(row => row.customer_id)).toEqual([ALPHA]);

            const fixed = await f.bootstrap(new FakeOrganizationAdapter(), 1);

            expect(fixed.results).toMatchObject({ created: 5, stale: 1 });
        });
    });

    it('rejects an invalid snapshot revision', () => {
        for (const revision of [-1, 1.5, Number.NaN]) {
            expect(
                () =>
                    new BootstrapOrganizationProjectionService(
                        new FakeOrganizationAdapter(),
                        { execute: () => ({ status: 'denied' }) },
                        revision
                    )
            ).toThrow(RangeError);
        }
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
    const db = writer.connectionForInfrastructure;

    return {
        bootstrap: (directory: FakeOrganizationAdapter, revision: number) =>
            new BootstrapOrganizationProjectionService(directory, applier, revision).run(),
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
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-organization-bootstrap-'));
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
