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
import { CatalogRoleManagementAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogRoleManagementAuditEventFactoryAdapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import {
    CUSTOMER_IAM_ADMIN_PERMISSION_IDS,
    CUSTOMER_IAM_ADMIN_ROLE_NAME,
} from '../../domain/authorization/IamAdministrativePermissions';
import { parseUnixTimestampSeconds } from '../../domain/durations/Duration';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import { AssignUserRoleService } from './AssignUserRoleService';

const ALPHA = parseCustomerId('1000000001');
const BETA = parseCustomerId('1000000002');
const SUSPENDED = parseCustomerId('1000000003');
const ADMIN_ROLE = 'role-alpha-admin';
const SALES_ROLE = 'role-alpha-sales';
const PARIS_ROLE = 'role-alpha-paris';
const BETA_ROLE = 'role-beta-sales';
const PLATFORM_ROLE = 'role-platform';
const SUSPENDED_ROLE = 'role-suspended-sales';

describe('AssignUserRoleService', () => {
    it('gives a member a customer or tenant role of the caller\'s customer, audited as that administrator', () => {
        withFixture(f => {
            expect(f.assign('admin-a', SALES_ROLE, 'newbie')).toEqual({
                status: 'completed',
                value: { roleId: SALES_ROLE, userId: 'newbie', outcome: 'assigned' },
            });
            expect(f.assign('admin-a', PARIS_ROLE, 'newbie')).toMatchObject({ status: 'completed' });
            expect(f.holds('newbie', SALES_ROLE) && f.holds('newbie', PARIS_ROLE)).toBe(true);

            expect(f.audit()).toMatchObject([
                {
                    action: 'authorization.role.assignment_created',
                    reasonCode: 'completed',
                    origin: 'http',
                    actor: { kind: 'user', id: 'admin-a' },
                    subject: { type: 'role-assignment', id: SALES_ROLE },
                    scope: { customerId: ALPHA },
                    principalKind: 'user',
                    principalId: 'newbie',
                },
                { subject: { id: PARIS_ROLE }, scope: { customerId: ALPHA, tenantId: 'paris' } },
            ]);
        });
    });

    it('is idempotent: an existing assignment is unchanged, with no write and no event', () => {
        withFixture(f => {
            f.assign('admin-a', SALES_ROLE, 'newbie');
            const events = f.audit().length;

            expect(f.assign('admin-a', SALES_ROLE, 'newbie')).toEqual({
                status: 'completed',
                value: { roleId: SALES_ROLE, userId: 'newbie', outcome: 'unchanged' },
            });
            expect(f.audit()).toHaveLength(events);
        });
    });

    it('lets an administrator make a member another administrator, or take a role themselves', () => {
        withFixture(f => {
            expect(f.assign('admin-a', ADMIN_ROLE, 'newbie')).toMatchObject({ value: { outcome: 'assigned' } });
            expect(f.assign('admin-a', SALES_ROLE, 'admin-a')).toMatchObject({ value: { outcome: 'assigned' } });
            expect(f.holds('newbie', ADMIN_ROLE) && f.holds('admin-a', SALES_ROLE)).toBe(true);
        });
    });

    it('answers one role-not-found, and one principal-not-found, that cannot be probed across customers', () => {
        withFixture(f => {
            for (const roleId of [BETA_ROLE, PLATFORM_ROLE, 'missing-role']) {
                expect(f.assign('admin-a', roleId, 'newbie')).toMatchObject({ status: 'denied', reasonCode: 'role-not-found' });
            }

            expect(f.assign('admin-a', '', 'newbie')).toMatchObject({ reasonCode: 'invalid-command' });
            expect(f.assign('admin-a', SALES_ROLE, '')).toMatchObject({ reasonCode: 'invalid-command' });

            // Unknown, never a member, and a member of another customer only: all the same, and never recorded.
            for (const userId of ['ghost', 'outsider', 'beta-user']) {
                expect(f.assign('admin-a', SALES_ROLE, userId)).toMatchObject({ reasonCode: 'principal-not-found' });
                expect(f.holds(userId, SALES_ROLE)).toBe(false);
            }

            const events = f.audit();
            expect(events.every(e => e.action === 'authorization.role.assignment_creation_denied')).toBe(true);
            expect(events.filter(e => e.reasonCode === 'role-not-found' || e.reasonCode === 'invalid-command')).toSatisfy(
                (list: readonly Record<string, unknown>[]) => list.every(e => !('subject' in e) && !('scope' in e))
            );
            expect(events.filter(e => e.reasonCode === 'principal-not-found')).toSatisfy(
                (list: readonly Record<string, unknown>[]) =>
                    list.length === 3 && list.every(e => !('principalId' in e) && (e.subject as { id: string }).id === SALES_ROLE)
            );
            expect(JSON.stringify(events)).not.toMatch(/beta-user|role-beta-sales|role-platform/);
        });
    });

    it('refuses a known member who cannot receive the role, naming why, and writes nothing', () => {
        withFixture(f => {
            expect(f.assign('admin-a', SALES_ROLE, 'sus-user')).toMatchObject({ reasonCode: 'principal-unavailable' });
            expect(f.assign('admin-a', SALES_ROLE, 'sus-member')).toMatchObject({ reasonCode: 'scope-unavailable' });
            expect(f.assign('admin-a', PARIS_ROLE, 'paris-less')).toMatchObject({ reasonCode: 'scope-unavailable' }); // no tenant membership
            expect(f.assign('susp-admin', SALES_ROLE, 'susp-member', SUSPENDED)).toMatchObject({ reasonCode: 'role-not-found' }); // Alpha's role, Suspended's caller
            expect(f.assign('susp-admin', SUSPENDED_ROLE, 'susp-member', SUSPENDED)).toMatchObject({ reasonCode: 'scope-unavailable' }); // suspended customer

            for (const [userId, roleId] of [
                ['sus-user', SALES_ROLE],
                ['sus-member', SALES_ROLE],
                ['paris-less', PARIS_ROLE],
                ['susp-member', SUSPENDED_ROLE],
            ] as const) {
                expect(f.holds(userId, roleId)).toBe(false);
            }

            expect(f.audit().find(e => e.reasonCode === 'principal-unavailable')).toMatchObject({
                action: 'authorization.role.assignment_creation_denied',
                actor: { kind: 'user', id: 'admin-a' },
                subject: { id: SALES_ROLE },
                principalId: 'sus-user',
            });
        });
    });

    it('adds the assignment and writes its audit event together, or neither', () => {
        withFixture(f => {
            f.writer.connectionForInfrastructure.exec(`
                CREATE TRIGGER reject_test_outbox_insert BEFORE INSERT ON outbox_events
                BEGIN SELECT RAISE(ABORT, 'test outbox unavailable'); END;
            `);

            expect(() => f.assign('admin-a', SALES_ROLE, 'newbie')).toThrow('test outbox unavailable');
            expect(f.holds('newbie', SALES_ROLE)).toBe(false);
        });
    });

    it('rejects a command without an authorized actor or with an invalid customer, before any transaction', () => {
        withFixture(f => {
            expect(() => f.service.execute({ customerId: ALPHA, roleId: SALES_ROLE, userId: 'newbie', auditContext: { origin: 'http' } })).toThrow(TypeError);
            expect(() =>
                f.service.execute({ customerId: 'nope', roleId: SALES_ROLE, userId: 'newbie', auditContext: { origin: 'http', actor: { kind: 'user', id: 'x' } } })
            ).toThrow();
            expect(f.holds('newbie', SALES_ROLE)).toBe(false);
            expect(f.audit()).toEqual([]);
        });
    });
});

type Fixture = ReturnType<typeof createFixture>;

const createFixture = (runtime: SqliteApplicationRuntime, writer: SqliteUnitOfWorkAdapter<undefined>) => {
    let counter = 0;
    const uuidV7 = {
        generate: () => parseUuidV7(`018f47a2-7b3c-7def-8abc-${(++counter).toString(16).padStart(12, '0')}`),
    };
    const clock = { now: () => parseUnixTimestampSeconds(1_000) };
    const service = new AssignUserRoleService(runtime, clock, new CatalogRoleManagementAuditEventFactoryAdapter(uuidV7));

    return {
        runtime,
        writer,
        service,
        assign: (actor: string, roleId: string, userId: string, customerId: string = ALPHA) =>
            service.execute({
                customerId,
                roleId,
                userId,
                auditContext: { origin: 'http', actor: { kind: 'user', id: actor } },
            }),
        holds: (userId: string, roleId: string) => runtime.runInTransaction(tx => tx.roles.hasUserRoleAssignment(userId, roleId)),
        audit: (): readonly Record<string, unknown>[] =>
            (
                writer.connectionForInfrastructure
                    .prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, rowid')
                    .all() as readonly { payload_json: string }[]
            ).map(row => JSON.parse(row.payload_json) as Record<string, unknown>),
    };
};

const withFixture = (run: (fixture: Fixture) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-assign-role-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const writer = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        seed(writer, runtime);
        run(createFixture(runtime, writer));
    } finally {
        writer.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};

const seed = (writer: SqliteUnitOfWorkAdapter<undefined>, runtime: SqliteApplicationRuntime): void => {
    const db = writer.connectionForInfrastructure;
    const customer = db.prepare(
        'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, 1, 1)'
    );
    customer.run(ALPHA, 'Alpha', 'active');
    customer.run(BETA, 'Beta', 'active');
    customer.run(SUSPENDED, 'Suspended', 'suspended');
    db.prepare(
        "INSERT INTO tenant_refs (customer_id, tenant_id, label, status, source_revision, updated_at_ms) VALUES (?, 'paris', 'Paris', 'active', 1, 1)"
    ).run(ALPHA);

    // [user, user status, customer, membership status]
    for (const [userId, userStatus, customerId, membershipStatus] of [
        ['admin-a', 'active', ALPHA, 'active'],
        ['newbie', 'active', ALPHA, 'active'],
        ['paris-less', 'active', ALPHA, 'active'],
        ['sus-user', 'suspended', ALPHA, 'active'],
        ['sus-member', 'active', ALPHA, 'suspended'],
        ['outsider', 'active', undefined, undefined],
        ['beta-user', 'active', BETA, 'active'],
        ['susp-admin', 'active', SUSPENDED, 'active'],
        ['susp-member', 'active', SUSPENDED, 'active'],
    ] as const) {
        db.prepare('INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, ?, 0, 1, 1)').run(
            userId,
            userStatus
        );

        if (customerId !== undefined) {
            db.prepare(
                'INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, 1, 1)'
            ).run(userId, customerId, membershipStatus);
        }
    }

    db.prepare("INSERT INTO tenant_memberships (user_id, customer_id, tenant_id, created_at_ms) VALUES ('newbie', ?, 'paris', 1)").run(ALPHA);

    runtime.runInTransaction(tx => {
        const customerScope = { kind: 'customer', customerId: ALPHA } as const;
        const parisScope = { kind: 'tenant', tenantKey: { customerId: ALPHA, tenantId: 'paris' } } as never;
        const create = (roleId: string, name: string, scope: never, permissionIds: readonly string[]) =>
            tx.roles.createRole({ roleId, name, scope, permissionIds, deniedPermissionIds: [], createdAtMs: 1 });

        create(ADMIN_ROLE, CUSTOMER_IAM_ADMIN_ROLE_NAME, customerScope as never, CUSTOMER_IAM_ADMIN_PERMISSION_IDS);
        create(SALES_ROLE, 'Sales', customerScope as never, []);
        create(PARIS_ROLE, 'Paris team', parisScope, []);
        create(BETA_ROLE, 'Sales', { kind: 'customer', customerId: BETA } as never, []);
        create(SUSPENDED_ROLE, 'Sales', { kind: 'customer', customerId: SUSPENDED } as never, []);
        create(PLATFORM_ROLE, 'Operator', { kind: 'platform' } as never, []);
        tx.roles.assignRoleToUser({ userId: 'admin-a', roleId: ADMIN_ROLE, scope: customerScope, createdAtMs: 1 });
    });
};
