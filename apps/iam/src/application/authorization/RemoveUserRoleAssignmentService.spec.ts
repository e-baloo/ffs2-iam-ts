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
import { RemoveUserRoleAssignmentService } from './RemoveUserRoleAssignmentService';

const ALPHA = parseCustomerId('1000000001');
const BETA = parseCustomerId('1000000002');
const ADMIN_ROLE = 'role-alpha-admin';
const SALES_ROLE = 'role-alpha-sales';
const PARIS_ROLE = 'role-alpha-paris';
const BETA_ADMIN_ROLE = 'role-beta-admin';
const PLATFORM_ROLE = 'role-platform';

describe('RemoveUserRoleAssignmentService', () => {
    it('removes a User from an ordinary role of the caller\'s customer or tenant, audited as that administrator', () => {
        withFixture(f => {
            expect(f.remove('admin-a', SALES_ROLE, 'member')).toEqual({
                status: 'completed',
                value: { roleId: SALES_ROLE, userId: 'member' },
            });
            expect(f.remove('admin-a', PARIS_ROLE, 'member')).toMatchObject({ status: 'completed' });
            expect(f.holds('member', SALES_ROLE)).toBe(false);
            expect(f.holds('member', PARIS_ROLE)).toBe(false);
            expect(f.roleExists(SALES_ROLE)).toBe(true); // only the assignment goes, never the role or its rules

            expect(f.audit()).toMatchObject([
                {
                    action: 'authorization.role.assignment_deleted',
                    reasonCode: 'completed',
                    origin: 'http',
                    actor: { kind: 'user', id: 'admin-a' },
                    subject: { type: 'role-assignment', id: SALES_ROLE },
                    scope: { customerId: ALPHA },
                    principalKind: 'user',
                    principalId: 'member',
                },
                {
                    action: 'authorization.role.assignment_deleted',
                    subject: { id: PARIS_ROLE },
                    scope: { customerId: ALPHA, tenantId: 'paris' },
                },
            ]);

            expect(f.remove('admin-a', SALES_ROLE, 'member')).toMatchObject({ status: 'denied', reasonCode: 'assignment-not-found' });
            expect(f.audit().at(-1)).toMatchObject({
                action: 'authorization.role.assignment_deletion_denied',
                reasonCode: 'assignment-not-found',
                actor: { kind: 'user', id: 'admin-a' },
                subject: { id: SALES_ROLE },
            });
        });
    });

    it('answers one role-not-found for a role of another customer, of the platform, unknown or malformed, never audited under it', () => {
        withFixture(f => {
            for (const roleId of [BETA_ADMIN_ROLE, PLATFORM_ROLE, 'missing-role', '']) {
                expect(f.remove('admin-a', roleId, 'beta-admin')).toMatchObject({ status: 'denied', reasonCode: roleId === '' ? 'invalid-command' : 'role-not-found' });
            }

            expect(f.remove('admin-a', SALES_ROLE, '')).toMatchObject({ reasonCode: 'invalid-command' });
            expect(f.holds('beta-admin', BETA_ADMIN_ROLE)).toBe(true);
            // No resolved role of this customer: the denial carries no subject and no foreign scope or id.
            for (const event of f.audit()) {
                expect(event).toMatchObject({ action: 'authorization.role.assignment_deletion_denied' });
                expect(event).not.toHaveProperty('subject');
                expect(event).not.toHaveProperty('scope');
            }
            expect(JSON.stringify(f.audit())).not.toContain(BETA_ADMIN_ROLE);
        });
    });

    it('refuses to remove the last active administrator, and lets an administrator leave while another remains', () => {
        withFixture(f => {
            // Admin A removes themselves while B is still an active administrator.
            expect(f.remove('admin-a', ADMIN_ROLE, 'admin-a')).toMatchObject({ status: 'completed' });
            expect(f.holds('admin-a', ADMIN_ROLE)).toBe(false);

            // B is now the only one: neither B nor anyone else can remove them.
            expect(f.remove('admin-b', ADMIN_ROLE, 'admin-b')).toMatchObject({ status: 'denied', reasonCode: 'last-administrator' });
            expect(f.holds('admin-b', ADMIN_ROLE)).toBe(true);
            expect(f.audit().at(-1)).toMatchObject({
                action: 'authorization.role.assignment_deletion_denied',
                reasonCode: 'last-administrator',
                actor: { kind: 'user', id: 'admin-b' },
                subject: { type: 'role-assignment', id: ADMIN_ROLE },
                scope: { customerId: ALPHA },
            });
        });
    });

    it('stops two administrators from removing each other: the second removal sees the first', () => {
        withFixture(f => {
            expect(f.remove('admin-a', ADMIN_ROLE, 'admin-b')).toMatchObject({ status: 'completed' });
            expect(f.remove('admin-b', ADMIN_ROLE, 'admin-a')).toMatchObject({ status: 'denied', reasonCode: 'last-administrator' });
            expect(f.holds('admin-a', ADMIN_ROLE)).toBe(true);
        });
    });

    it('counts only active Users with an active membership, and always lets access be withdrawn from an inactive holder', () => {
        withFixture(f => {
            // C holds the role but is a suspended member and D is a suspended User: neither protects the others.
            expect(f.holds('admin-c', ADMIN_ROLE) && f.holds('admin-d', ADMIN_ROLE)).toBe(true);
            expect(f.remove('admin-a', ADMIN_ROLE, 'admin-b')).toMatchObject({ status: 'completed' });
            expect(f.remove('admin-a', ADMIN_ROLE, 'admin-a')).toMatchObject({ reasonCode: 'last-administrator' });

            // An inactive holder is never "the last": its removal is permitted and changes nobody's protection.
            expect(f.remove('admin-a', ADMIN_ROLE, 'admin-c')).toMatchObject({ status: 'completed' });
            expect(f.remove('admin-a', ADMIN_ROLE, 'admin-d')).toMatchObject({ status: 'completed' });
            expect(f.remove('admin-a', ADMIN_ROLE, 'admin-a')).toMatchObject({ reasonCode: 'last-administrator' });
        });
    });

    it('applies the rule only to the customer administrator role', () => {
        withFixture(f => {
            expect(f.remove('admin-a', SALES_ROLE, 'member')).toMatchObject({ status: 'completed' }); // sole holder of an ordinary role
            expect(f.holds('member', SALES_ROLE)).toBe(false);
        });
    });

    it('removes the assignment and writes its audit event together, or neither', () => {
        withFixture(f => {
            f.writer.connectionForInfrastructure.exec(`
                CREATE TRIGGER reject_test_outbox_insert BEFORE INSERT ON outbox_events
                BEGIN SELECT RAISE(ABORT, 'test outbox unavailable'); END;
            `);

            expect(() => f.remove('admin-a', SALES_ROLE, 'member')).toThrow('test outbox unavailable');
            expect(f.holds('member', SALES_ROLE)).toBe(true);
        });
    });

    it('rejects a command without an authorized actor or with an invalid customer, before any transaction', () => {
        withFixture(f => {
            expect(() => f.service.execute({ customerId: ALPHA, roleId: SALES_ROLE, userId: 'member', auditContext: { origin: 'http' } })).toThrow(TypeError);
            expect(() =>
                f.service.execute({ customerId: 'nope', roleId: SALES_ROLE, userId: 'member', auditContext: { origin: 'http', actor: { kind: 'user', id: 'x' } } })
            ).toThrow();
            expect(f.holds('member', SALES_ROLE)).toBe(true);
            expect(f.audit()).toEqual([]);
        });
    });

    it('keeps the administrator catalog set in the role it protects', () => {
        withFixture(f => {
            const role = f.runtime.runInTransaction(tx => tx.roles.findRole(ADMIN_ROLE));

            expect([...role!.permissionIds].sort()).toEqual([...CUSTOMER_IAM_ADMIN_PERMISSION_IDS].sort());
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
    const service = new RemoveUserRoleAssignmentService(runtime, clock, new CatalogRoleManagementAuditEventFactoryAdapter(uuidV7));

    return {
        runtime,
        writer,
        service,
        remove: (actor: string, roleId: string, userId: string) =>
            service.execute({
                customerId: ALPHA,
                roleId,
                userId,
                auditContext: { origin: 'http', actor: { kind: 'user', id: actor } },
            }),
        holds: (userId: string, roleId: string) => runtime.runInTransaction(tx => tx.roles.hasUserRoleAssignment(userId, roleId)),
        roleExists: (roleId: string) => runtime.runInTransaction(tx => tx.roles.findRole(roleId)) !== undefined,
        audit: (): readonly Record<string, unknown>[] =>
            (
                writer.connectionForInfrastructure
                    .prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, rowid')
                    .all() as readonly { payload_json: string }[]
            ).map(row => JSON.parse(row.payload_json) as Record<string, unknown>),
    };
};

const withFixture = (run: (fixture: Fixture) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-remove-assignment-'));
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
    db.prepare(
        "INSERT INTO tenant_refs (customer_id, tenant_id, label, status, source_revision, updated_at_ms) VALUES (?, 'paris', 'Paris', 'active', 1, 1)"
    ).run(ALPHA);

    // [user, user status, Alpha membership status]
    for (const [userId, userStatus, membershipStatus] of [
        ['admin-a', 'active', 'active'],
        ['admin-b', 'active', 'active'],
        ['admin-c', 'active', 'suspended'], // suspended member
        ['admin-d', 'suspended', 'active'], // suspended User
        ['member', 'active', 'active'],
    ] as const) {
        db.prepare('INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, ?, 0, 1, 1)').run(
            userId,
            userStatus
        );
        db.prepare(
            'INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, 1, 1)'
        ).run(userId, ALPHA, membershipStatus);
    }

    db.prepare("INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES ('beta-admin', 'active', 0, 1, 1)").run();
    db.prepare(
        "INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES ('beta-admin', ?, 'active', 1, 1)"
    ).run(BETA);
    db.prepare("INSERT INTO tenant_memberships (user_id, customer_id, tenant_id, created_at_ms) VALUES ('member', ?, 'paris', 1)").run(ALPHA);

    runtime.runInTransaction(tx => {
        const customerScope = { kind: 'customer', customerId: ALPHA } as const;
        const parisScope = { kind: 'tenant', tenantKey: { customerId: ALPHA, tenantId: 'paris' } } as never;
        const create = (roleId: string, name: string, scope: never, permissionIds: readonly string[]) =>
            tx.roles.createRole({ roleId, name, scope, permissionIds, deniedPermissionIds: [], createdAtMs: 1 });

        create(ADMIN_ROLE, CUSTOMER_IAM_ADMIN_ROLE_NAME, customerScope as never, CUSTOMER_IAM_ADMIN_PERMISSION_IDS);
        create(SALES_ROLE, 'Sales', customerScope as never, []);
        create(PARIS_ROLE, 'Paris team', parisScope, []);
        create(BETA_ADMIN_ROLE, CUSTOMER_IAM_ADMIN_ROLE_NAME, { kind: 'customer', customerId: BETA } as never, CUSTOMER_IAM_ADMIN_PERMISSION_IDS);
        create(PLATFORM_ROLE, 'Operator', { kind: 'platform' } as never, []);

        for (const userId of ['admin-a', 'admin-b', 'admin-c', 'admin-d']) {
            tx.roles.assignRoleToUser({ userId, roleId: ADMIN_ROLE, scope: customerScope, createdAtMs: 1 });
        }

        tx.roles.assignRoleToUser({ userId: 'member', roleId: SALES_ROLE, scope: customerScope, createdAtMs: 1 });
        tx.roles.assignRoleToUser({ userId: 'member', roleId: PARIS_ROLE, scope: parisScope, createdAtMs: 1 });
        tx.roles.assignRoleToUser({ userId: 'beta-admin', roleId: BETA_ADMIN_ROLE, scope: { kind: 'customer', customerId: BETA }, createdAtMs: 1 });
    });
};
