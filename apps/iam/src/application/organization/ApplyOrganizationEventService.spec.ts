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
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations/Duration';
import { parseUuidV7 } from '../../types/UuidV7';
import {
    ORGANIZATION_QUARANTINE_MAX_PER_CUSTOMER,
    ORGANIZATION_QUARANTINE_MAX_TOTAL,
} from '../ports/OrganizationProjectionRepositoryPort';
import { ApplyOrganizationEventService } from './ApplyOrganizationEventService';

const ALPHA = '1000000001';
const BETA = '1000000002';
const NOW_MS = 5_000_000;

const customer = (revision: number, status = 'active', extra: Record<string, unknown> = {}) => ({
    eventId: `evt-customer-${revision}`,
    entity: 'customer',
    customerId: ALPHA,
    sourceRevision: revision,
    status,
    label: `Alpha r${revision}`,
    ...extra,
});

const tenant = (
    revision: number,
    status = 'active',
    customerId = ALPHA,
    tenantId = 'paris',
    extra: Record<string, unknown> = {}
) => ({
    eventId: `evt-tenant-${customerId}-${tenantId}-${revision}`,
    entity: 'tenant',
    customerId,
    tenantId,
    sourceRevision: revision,
    status,
    label: `${tenantId} r${revision}`,
    ...extra,
});

describe('ApplyOrganizationEventService', () => {
    describe('customers', () => {
        it('creates a customer projection and audits the status without any label', () => {
            withFixture(f => {
                expect(f.apply(customer(3))).toEqual({
                    status: 'completed',
                    value: { entity: 'customer', customerId: ALPHA, result: 'created', releasedTenantCount: 0 },
                });
                expect(f.customer(ALPHA)).toEqual({ label: 'Alpha r3', status: 'active', sourceRevision: 3 });
                expect(f.audit()).toEqual([
                    expect.objectContaining({
                        action: 'organization.customer.status_applied',
                        reasonCode: 'completed',
                        origin: 'organization-consumer',
                        actor: { kind: 'system', id: 'organization-consumer' },
                        subject: { type: 'customer', id: ALPHA },
                        scope: { customerId: ALPHA },
                        resultingStatus: 'active',
                        sourceRevision: 3,
                        correlationId: 'evt-customer-3',
                    }),
                ]);
                expect(JSON.stringify(f.audit())).not.toContain('Alpha');
                expect(f.auditColumns()).toEqual([{ resulting_status: 'active', source_revision: 3 }]);
            });
        });

        it('audits a status change but not a label-only or revision-only advance, and keeps the newest label', () => {
            withFixture(f => {
                f.apply(customer(1));
                expect(f.apply(customer(2, 'active', { label: 'Renamed' }))).toMatchObject({ value: { result: 'updated' } });
                expect(f.apply(customer(3, 'suspended'))).toMatchObject({ value: { result: 'status-changed' } });
                expect(f.apply(customer(4, 'suspended'))).toMatchObject({ value: { result: 'updated' } });
                expect(f.apply(customer(5, 'active'))).toMatchObject({ value: { result: 'status-changed' } });

                expect(f.customer(ALPHA)).toMatchObject({ status: 'active', sourceRevision: 5 });
                expect(f.audit().map(event => [event.resultingStatus, event.sourceRevision])).toEqual([
                    ['active', 1],
                    ['suspended', 3],
                    ['active', 5],
                ]);
            });
        });

        it('treats a repeated or older revision as a silent no-op that never overwrites newer state', () => {
            withFixture(f => {
                f.apply(customer(5, 'suspended'));
                const before = f.audit().length;

                for (const revision of [5, 4, 0]) {
                    expect(f.apply(customer(revision, 'active', { label: 'Old' }))).toMatchObject({ value: { result: 'stale' } });
                }

                expect(f.customer(ALPHA)).toEqual({ label: 'Alpha r5', status: 'suspended', sourceRevision: 5 });
                expect(f.audit()).toHaveLength(before);
            });
        });

        it('keeps a deleted customer as a tombstone that no later event revives', () => {
            withFixture(f => {
                f.apply(customer(1));
                f.apply(customer(2, 'deleted'));

                expect(f.apply(customer(3, 'active'))).toMatchObject({ value: { result: 'tombstoned' } });
                expect(f.apply(customer(4, 'suspended', { label: 'Back' }))).toMatchObject({ value: { result: 'tombstoned' } });
                expect(f.apply(customer(1, 'active'))).toMatchObject({ value: { result: 'stale' } }); // late replay
                expect(f.customer(ALPHA)).toEqual({ label: 'Alpha r2', status: 'deleted', sourceRevision: 2 });
                expect(f.audit().map(event => event.resultingStatus)).toEqual(['active', 'deleted']);
            });
        });

        it('can create a customer directly as deleted or suspended; such a row can never authorize', () => {
            withFixture(f => {
                f.apply(customer(1, 'deleted'));
                f.apply({ ...customer(1, 'suspended'), customerId: BETA, eventId: 'evt-beta' });

                expect(f.customer(ALPHA)?.status).toBe('deleted');
                expect(f.customer(BETA)?.status).toBe('suspended');
            });
        });
    });

    describe('tenants', () => {
        it('projects a tenant under an existing customer with its concrete scope, whatever the customer status', () => {
            withFixture(f => {
                f.apply(customer(1, 'suspended'));

                expect(f.apply(tenant(7))).toEqual({
                    status: 'completed',
                    value: { entity: 'tenant', customerId: ALPHA, tenantId: 'paris', result: 'created', releasedTenantCount: 0 },
                });
                expect(f.tenant(ALPHA, 'paris')).toEqual({ label: 'paris r7', status: 'active', sourceRevision: 7 });
                expect(f.audit().at(-1)).toMatchObject({
                    action: 'organization.tenant.status_applied',
                    subject: { type: 'tenant', id: 'paris' },
                    scope: { customerId: ALPHA, tenantId: 'paris' },
                    resultingStatus: 'active',
                    sourceRevision: 7,
                });
            });
        });

        it('keeps equal tenant slugs of different customers independent', () => {
            withFixture(f => {
                f.apply(customer(1));
                f.apply({ ...customer(1), customerId: BETA, eventId: 'evt-beta' });
                f.apply(tenant(1, 'active', ALPHA));
                f.apply(tenant(1, 'active', BETA));
                f.apply(tenant(2, 'suspended', ALPHA));

                expect(f.tenant(ALPHA, 'paris')?.status).toBe('suspended');
                expect(f.tenant(BETA, 'paris')?.status).toBe('active');
            });
        });

        it('applies the same fence, audit and tombstone rules as for customers', () => {
            withFixture(f => {
                f.apply(customer(1));
                f.apply(tenant(1));

                expect(f.apply(tenant(2, 'active', ALPHA, 'paris', { label: 'Renamed' }))).toMatchObject({
                    value: { result: 'updated' },
                });
                expect(f.apply(tenant(2))).toMatchObject({ value: { result: 'stale' } });
                expect(f.apply(tenant(3, 'deleted'))).toMatchObject({ value: { result: 'status-changed' } });
                expect(f.apply(tenant(4, 'active'))).toMatchObject({ value: { result: 'tombstoned' } });
                expect(f.tenant(ALPHA, 'paris')).toMatchObject({ status: 'deleted', sourceRevision: 3 });
                expect(f.audit().filter(event => event.action === 'organization.tenant.status_applied')).toHaveLength(2);
            });
        });
    });

    describe('missing parent', () => {
        it('quarantines the tenant without projecting it, audits parent-unavailable once, and keeps only the newest revision', () => {
            withFixture(f => {
                expect(f.apply(tenant(2))).toEqual({
                    status: 'completed',
                    value: {
                        entity: 'tenant',
                        customerId: ALPHA,
                        tenantId: 'paris',
                        result: 'quarantined',
                        releasedTenantCount: 0,
                    },
                });
                expect(f.tenant(ALPHA, 'paris')).toBeUndefined();
                expect(f.quarantine()).toEqual([{ tenant_id: 'paris', source_revision: 2, status: 'active' }]);
                expect(f.audit()).toEqual([
                    expect.objectContaining({
                        action: 'organization.tenant.status_application_rejected',
                        reasonCode: 'parent-unavailable',
                        subject: { type: 'tenant', id: 'paris' },
                        scope: { customerId: ALPHA, tenantId: 'paris' },
                    }),
                ]);
                expect(f.audit()[0]).not.toHaveProperty('resultingStatus');

                expect(f.apply(tenant(2))).toMatchObject({ value: { result: 'stale' } });
                expect(f.apply(tenant(1, 'suspended'))).toMatchObject({ value: { result: 'stale' } });
                expect(f.audit()).toHaveLength(1);

                expect(f.apply(tenant(5, 'suspended'))).toMatchObject({ value: { result: 'quarantined' } });
                expect(f.quarantine()).toEqual([{ tenant_id: 'paris', source_revision: 5, status: 'suspended' }]);
            });
        });

        it('bounds the quarantine per customer and in total, rejecting with an audit and never evicting a held tenant (ADR-097)', () => {
            withFixture(f => {
                const fill = (customerId: string, count: number) =>
                    f.writer.connectionForInfrastructure
                        .prepare(
                            `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
                             INSERT INTO organization_quarantined_tenants
                                 (customer_id, tenant_id, event_id, label, status, source_revision, received_at_ms)
                             SELECT ?, 'seed-' || i, 'seed-' || i, 'Seed', 'active', 1, 1 FROM n`
                        )
                        .run(count, customerId);

                fill(ALPHA, ORGANIZATION_QUARANTINE_MAX_PER_CUSTOMER);

                // A new tenant of a full customer is refused, audited with its own reason, and stored nowhere.
                expect(f.apply(tenant(2, 'active', ALPHA, 'one-too-many'))).toEqual({
                    status: 'denied',
                    reasonCode: 'quarantine-full',
                    auditPersisted: true,
                });
                expect(f.quarantine()).toHaveLength(ORGANIZATION_QUARANTINE_MAX_PER_CUSTOMER);
                expect(f.audit()).toEqual([
                    expect.objectContaining({
                        action: 'organization.tenant.status_application_rejected',
                        reasonCode: 'quarantine-full',
                        subject: { type: 'tenant', id: 'one-too-many' },
                        scope: { customerId: ALPHA, tenantId: 'one-too-many' },
                    }),
                ]);

                // A tenant already held can still advance to a newer revision (it does not grow the quarantine), or is stale.
                expect(f.apply(tenant(5, 'suspended', ALPHA, 'seed-7'))).toMatchObject({ value: { result: 'quarantined' } });
                expect(f.apply(tenant(1, 'active', ALPHA, 'seed-7'))).toMatchObject({ value: { result: 'stale' } });
                expect(f.quarantine().find(row => row.tenant_id === 'seed-7')).toMatchObject({ source_revision: 5, status: 'suspended' });

                // Another customer is still served until the global bound is reached.
                expect(f.apply(tenant(2, 'active', BETA, 'fits'))).toMatchObject({ value: { result: 'quarantined' } });

                // Fill the rest of the global bound with other customers: 1 001 held so far, then 8 x 1 000 and 999.
                for (let index = 1; index <= 8; index += 1) {
                    fill(`200000000${index}`, ORGANIZATION_QUARANTINE_MAX_PER_CUSTOMER);
                }
                fill('2000000009', ORGANIZATION_QUARANTINE_MAX_TOTAL - 1_001 - 8 * ORGANIZATION_QUARANTINE_MAX_PER_CUSTOMER);
                expect(f.quarantine()).toHaveLength(ORGANIZATION_QUARANTINE_MAX_TOTAL);
                expect(f.apply(tenant(2, 'active', '4000000001', 'overflow'))).toMatchObject({
                    status: 'denied',
                    reasonCode: 'quarantine-full',
                });
                expect(f.quarantine()).toHaveLength(ORGANIZATION_QUARANTINE_MAX_TOTAL);

                // Creating the customer releases its waiting tenants and frees room again.
                expect(f.apply(customer(1))).toMatchObject({ value: { releasedTenantCount: ORGANIZATION_QUARANTINE_MAX_PER_CUSTOMER } });
                expect(f.quarantine()).toHaveLength(ORGANIZATION_QUARANTINE_MAX_TOTAL - ORGANIZATION_QUARANTINE_MAX_PER_CUSTOMER);
            });
        });

        it('applies the quarantined tenants in the same transaction as the customer creation, then empties the quarantine', () => {
            withFixture(f => {
                f.apply(tenant(2));
                f.apply(tenant(1, 'active', ALPHA, 'lyon'));
                f.apply(tenant(9, 'active', BETA, 'rome')); // another customer's, untouched

                const result = f.apply(customer(4));

                expect(result).toMatchObject({ status: 'completed', value: { result: 'created', releasedTenantCount: 2 } });
                expect(f.tenant(ALPHA, 'paris')).toEqual({ label: 'paris r2', status: 'active', sourceRevision: 2 });
                expect(f.tenant(ALPHA, 'lyon')).toMatchObject({ sourceRevision: 1 });
                expect(f.quarantine()).toEqual([{ tenant_id: 'rome', source_revision: 9, status: 'active' }]);
                expect(
                    f
                        .audit()
                        .filter(event => String(event.action).endsWith('status_applied'))
                        .map(event => [event.action, (event.subject as { id: string }).id, event.correlationId])
                ).toEqual([
                    ['organization.customer.status_applied', ALPHA, 'evt-customer-4'],
                    ['organization.tenant.status_applied', 'lyon', `evt-tenant-${ALPHA}-lyon-1`],
                    ['organization.tenant.status_applied', 'paris', `evt-tenant-${ALPHA}-paris-2`],
                ]);
            });
        });

        it('does not release anything when an existing customer merely advances', () => {
            withFixture(f => {
                f.apply(customer(1));
                f.apply(customer(2, 'suspended'));
                expect(f.quarantine()).toEqual([]);
            });
        });
    });

    describe('rejected events', () => {
        const malformed: ReadonlyArray<readonly [string, unknown]> = [
            ['not an object', 'customer'],
            ['null', null],
            ['an array', []],
            ['unknown status', customer(1, 'enabled')],
            ['status in other case', customer(1, 'ACTIVE')],
            ['missing status', { ...customer(1), status: undefined }],
            ['extra key', customer(1, 'active', { sourceBc: 'organization' })],
            ['tenantId on a customer', customer(1, 'active', { tenantId: 'paris' })],
            ['tenant without tenantId', { ...tenant(1), tenantId: undefined }],
            ['bad customer id', customer(1, 'active', { customerId: 'abc' })],
            ['bad tenant id', tenant(1, 'active', ALPHA, 'Bad_Slug')],
            ['unknown entity', customer(1, 'active', { entity: 'organization' })],
            ['negative revision', customer(-1)],
            ['fractional revision', customer(1.5)],
            ['string revision', customer(1, 'active', { sourceRevision: '1' })],
            ['empty label', customer(1, 'active', { label: '' })],
            ['padded label', customer(1, 'active', { label: ' Alpha' })],
            ['control character in label', customer(1, 'active', { label: 'Al\u0000pha' })],
            ['label over 200 characters', customer(1, 'active', { label: 'x'.repeat(201) })],
            ['missing event id', customer(1, 'active', { eventId: undefined })],
            ['event id with a space', customer(1, 'active', { eventId: 'a b' })],
        ];

        it.each(malformed)('rejects %s with schema-rejected and writes no projection', (_name, event) => {
            withFixture(f => {
                expect(f.apply(event)).toEqual({ status: 'denied', reasonCode: 'schema-rejected', auditPersisted: true });
                expect(f.customer(ALPHA)).toBeUndefined();
                expect(f.tenant(ALPHA, 'paris')).toBeUndefined();
                expect(f.quarantine()).toEqual([]);
                expect(f.audit()).toHaveLength(1);
                expect(f.audit()[0]).toMatchObject({ reasonCode: 'schema-rejected', origin: 'organization-consumer' });
                expect(f.audit()[0]).not.toHaveProperty('resultingStatus');
            });
        });

        it('attributes a rejection to the entity only when the event identified one', () => {
            withFixture(f => {
                f.apply(customer(1, 'enabled'));
                f.apply(tenant(1, 'enabled'));
                f.apply(customer(1, 'active', { customerId: 'abc' }));

                expect(f.audit().map(event => [event.action, event.subject, event.scope, event.correlationId])).toEqual([
                    [
                        'organization.customer.status_application_rejected',
                        { type: 'customer', id: ALPHA },
                        { customerId: ALPHA },
                        'evt-customer-1',
                    ],
                    [
                        'organization.tenant.status_application_rejected',
                        { type: 'tenant', id: 'paris' },
                        { customerId: ALPHA, tenantId: 'paris' },
                        `evt-tenant-${ALPHA}-paris-1`,
                    ],
                    ['organization.customer.status_application_rejected', undefined, undefined, 'evt-customer-1'],
                ]);
            });
        });

        it('never reads an unknown status as active, even for an existing customer', () => {
            withFixture(f => {
                f.apply(customer(1, 'suspended'));
                f.apply(customer(2, 'enabled'));

                expect(f.customer(ALPHA)).toMatchObject({ status: 'suspended', sourceRevision: 1 });
            });
        });
    });

    describe('transaction', () => {
        it('commits projection and audit together, or neither', () => {
            withFixture(f => {
                f.writer.connectionForInfrastructure.exec(`
                    CREATE TRIGGER reject_test_outbox_insert BEFORE INSERT ON outbox_events
                    BEGIN SELECT RAISE(ABORT, 'test outbox unavailable'); END;
                `);

                expect(() => f.apply(customer(1))).toThrow('test outbox unavailable');
                expect(f.customer(ALPHA)).toBeUndefined();
                expect(() => f.apply(tenant(1))).toThrow('test outbox unavailable');
                expect(f.quarantine()).toEqual([]);
            });
        });

        it('rolls the customer back when releasing a quarantined tenant fails', () => {
            withFixture(f => {
                f.apply(tenant(1));
                f.writer.connectionForInfrastructure.exec(`
                    CREATE TRIGGER reject_tenant_audit BEFORE INSERT ON outbox_events
                    WHEN json_extract(NEW.payload_json, '$.action') = 'organization.tenant.status_applied'
                    BEGIN SELECT RAISE(ABORT, 'tenant audit unavailable'); END;
                `);

                expect(() => f.apply(customer(1))).toThrow('tenant audit unavailable');
                expect(f.customer(ALPHA)).toBeUndefined();
                expect(f.quarantine()).toHaveLength(1); // still waiting, not lost
            });
        });

        it('fences stale writes at the row level too', () => {
            withFixture(f => {
                f.apply(customer(3));
                const save = (sourceRevision: number) =>
                    f.runtime.runInTransaction(tx =>
                        tx.organizationProjection.saveCustomer({
                            customerId: ALPHA as never,
                            label: 'x',
                            status: 'active',
                            sourceRevision,
                            updatedAtMs: 1,
                        })
                    );

                expect(() => save(3)).toThrow(RangeError);
                expect(() => save(2)).toThrow(RangeError);
                expect(f.customer(ALPHA)?.sourceRevision).toBe(3);
            });
        });
    });
});

type Fixture = ReturnType<typeof createFixture>;

const createFixture = (runtime: SqliteApplicationRuntime, writer: SqliteUnitOfWorkAdapter<undefined>) => {
    let counter = 0;
    const clock = { now: () => parseUnixTimestampSeconds(NOW_MS / 1_000) };
    const auditEvents = new CatalogOrganizationAuditEventFactoryAdapter({
        generate: () => parseUuidV7(`018f47a2-7b3c-7def-8abc-${(++counter).toString(16).padStart(12, '0')}`),
    });
    const service = new ApplyOrganizationEventService(runtime, clock, auditEvents);
    const db = writer.connectionForInfrastructure;

    return {
        runtime,
        writer,
        apply: (event: unknown) => service.execute({ event }),
        customer: (customerId: string) =>
            runtime.runInTransaction(tx => tx.organizationProjection.findCustomer(customerId as never)),
        tenant: (customerId: string, tenantId: string) =>
            runtime.runInTransaction(tx => tx.organizationProjection.findTenant(customerId as never, tenantId as never)),
        quarantine: () =>
            db
                .prepare(
                    'SELECT tenant_id, source_revision, status FROM organization_quarantined_tenants ORDER BY customer_id, tenant_id'
                )
                .all() as readonly { tenant_id: string; source_revision: number; status: string }[],
        audit: (): readonly Record<string, unknown>[] =>
            (
                db.prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, rowid').all() as readonly {
                    payload_json: string;
                }[]
            ).map(row => JSON.parse(row.payload_json) as Record<string, unknown>),
        auditColumns: () =>
            db.prepare('SELECT resulting_status, source_revision FROM audit_events ORDER BY rowid').all() as readonly {
                resulting_status: string | null;
                source_revision: number | null;
            }[],
    };
};

const withFixture = (run: (fixture: Fixture) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-organization-event-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const writer = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        run(createFixture(runtime, writer));
    } finally {
        writer.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
