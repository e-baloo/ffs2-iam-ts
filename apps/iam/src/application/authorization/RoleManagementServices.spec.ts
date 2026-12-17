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
import type { AuthenticatedCustomerPrincipal } from '../authentication/AuthenticateCustomerAccessTokenService';
import { parseUnixTimestampSeconds } from '../../domain/durations/Duration';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import { ManageRoleAssignmentsService } from './ManageRoleAssignmentsService';
import { ManageRolePermissionsService } from './ManageRolePermissionsService';
import { ManageRolesService } from './ManageRolesService';

const ALPHA = parseCustomerId('1000000001');
const BETA = parseCustomerId('1000000002');
const SUSPENDED = parseCustomerId('1000000003');
const MACHINE_ID = '018f47a2-7b3c-7def-8abc-00000000a001';
const OPERATOR_ID = 'operator-1';
const PLAIN_USER_ID = 'plain-user';
const NOW_MS = 1_000_000;
const ALPHA_ROLE = { kind: 'customer', customerId: ALPHA } as const;
const PARIS_ROLE = { kind: 'tenant', customerId: ALPHA, tenantId: 'paris' } as const;

describe('role management use cases', () => {
    it('creates an empty customer- or tenant-owned role with its audit event, and rejects invalid requests', () => {
        withFixture(f => {
            const created = f.roles.createRole({ name: 'Sales admin', ownerScope: ALPHA_ROLE, authenticatedOperator: f.operator });
            expect(created).toMatchObject({ status: 'completed' });
            const roleId = created.status === 'completed' ? created.value.roleId : '';
            expect(f.runtime.runInTransaction(tx => tx.roles.findRole(roleId))).toMatchObject({
                id: roleId,
                scope: { kind: 'customer', customerId: ALPHA },
                permissionIds: [],
                deniedPermissionIds: [],
            });
            expect(f.roles.createRole({ name: 'Sales admin', ownerScope: PARIS_ROLE, authenticatedOperator: f.operator })).toMatchObject({
                status: 'completed',
            }); // same name, different owner scope
            expect(f.audit()[0]).toMatchObject({
                action: 'authorization.role.created',
                reasonCode: 'completed',
                actor: { kind: 'platform-operator', id: OPERATOR_ID },
                subject: { type: 'role', id: roleId },
                scope: { customerId: ALPHA },
            });
            expect(JSON.stringify(f.audit())).not.toContain('Sales admin'); // names never reach audit

            const denied = (input: Record<string, unknown>) =>
                f.roles.createRole({ name: 'x', ownerScope: ALPHA_ROLE, authenticatedOperator: f.operator, ...input } as never);

            expect(denied({ name: 'Sales admin' })).toMatchObject({ status: 'denied', reasonCode: 'role-already-exists' });
            expect(denied({ ownerScope: { kind: 'customer', customerId: SUSPENDED } })).toMatchObject({ reasonCode: 'owner-scope-unavailable' });
            expect(denied({ ownerScope: { kind: 'customer', customerId: '1000000009' } })).toMatchObject({ reasonCode: 'owner-scope-unavailable' });
            expect(denied({ ownerScope: { kind: 'tenant', customerId: ALPHA, tenantId: 'nowhere' } })).toMatchObject({
                reasonCode: 'owner-scope-unavailable',
            });
            expect(denied({ ownerScope: { kind: 'platform' } })).toMatchObject({ reasonCode: 'invalid-command' });
            expect(denied({ name: ' padded ' })).toMatchObject({ reasonCode: 'invalid-command' });
            expect(denied({ name: '' })).toMatchObject({ reasonCode: 'invalid-command' });
            expect(denied({ name: 'customer-iam-admin' })).toMatchObject({ reasonCode: 'invalid-command' }); // reserved name
            expect(f.roleCount()).toBe(2);
            expect(f.audit().filter(e => e.action === 'authorization.role.creation_denied').map(e => e.reasonCode)).toEqual([
                'role-already-exists',
                'owner-scope-unavailable',
                'owner-scope-unavailable',
                'owner-scope-unavailable',
                'invalid-command',
                'invalid-command',
                'invalid-command',
                'invalid-command',
            ]);
        });
    });

    it('requires an active platform operator with strictly fresh proof and mutates nothing otherwise', () => {
        withFixture(f => {
            const attempt = (principal: unknown) =>
                f.roles.createRole({ name: 'Denied', ownerScope: ALPHA_ROLE, authenticatedOperator: principal });

            expect(attempt(f.plainUser)).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            expect(attempt(undefined)).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            expect(attempt({ ...f.operator, userId: 'ghost' })).toMatchObject({ reasonCode: 'actor-not-authorized' });
            f.setNowMs(1_200_000); // proof authenticated at 900 000 ms is exactly PT5M old: strictly stale
            expect(attempt(f.operator)).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });

            expect(f.roleCount()).toBe(0);
            expect(f.audit().map(e => [e.action, e.reasonCode, (e.actor as { kind: string } | undefined)?.kind])).toEqual([
                ['authorization.role.creation_denied', 'actor-not-authorized', 'user'],
                ['authorization.role.creation_denied', 'actor-not-authorized', undefined],
                ['authorization.role.creation_denied', 'actor-not-authorized', 'user'],
                ['authorization.role.creation_denied', 'actor-not-authorized', 'platform-operator'],
            ]);
        });
    });

    it('deletes only an empty role; non-empty and unknown roles are denied with audit', () => {
        withFixture(f => {
            const roleId = f.newRole();
            f.permissions.addPermission({ roleId, permissionId: 'crm:contact.read', authenticatedOperator: f.operator });

            expect(f.roles.deleteRole({ roleId, authenticatedOperator: f.operator })).toMatchObject({
                status: 'denied',
                reasonCode: 'invalid-command',
            });
            f.permissions.removePermission({ roleId, permissionId: 'crm:contact.read', authenticatedOperator: f.operator });
            expect(f.roles.deleteRole({ roleId, authenticatedOperator: f.operator })).toEqual({
                status: 'completed',
                value: { roleId },
            });
            expect(f.runtime.runInTransaction(tx => tx.roles.findRole(roleId))).toBeUndefined();
            expect(f.roles.deleteRole({ roleId, authenticatedOperator: f.operator })).toMatchObject({ reasonCode: 'role-not-found' });
            expect(f.roles.deleteRole({ roleId: '', authenticatedOperator: f.operator })).toMatchObject({ reasonCode: 'invalid-command' });

            const events = f.audit().filter(e => String(e.action).startsWith('authorization.role.delet'));
            expect(events.map(e => [e.action, e.reasonCode, (e.subject as { type: string } | undefined)?.type])).toEqual([
                ['authorization.role.deletion_denied', 'invalid-command', 'role'],
                ['authorization.role.deleted', 'completed', 'role'],
                ['authorization.role.deletion_denied', 'role-not-found', undefined],
                ['authorization.role.deletion_denied', 'invalid-command', undefined],
            ]);
        });
    });

    it('grants only catalog-known, customer-approved PermissionIds and audits each exact change', () => {
        withFixture(f => {
            const roleId = f.newRole();
            const grant = (permissionId: string) =>
                f.permissions.addPermission({ roleId, permissionId, authenticatedOperator: f.operator });

            expect(grant('crm:contact.read')).toEqual({ status: 'completed', value: { roleId, permissionId: 'crm:contact.read' } });
            expect(grant('crm:contact.read')).toMatchObject({ reasonCode: 'permission-already-assigned' });
            expect(grant('crm:contact.admin')).toMatchObject({ reasonCode: 'permission-not-found' }); // in catalog, not approved
            expect(grant('erp:invoice.read')).toMatchObject({ reasonCode: 'permission-not-found' }); // no catalog
            expect(grant('bc-iam:role.manage')).toMatchObject({ reasonCode: 'permission-not-found' }); // reserved namespace
            expect(grant('CRM:Bad')).toMatchObject({ reasonCode: 'invalid-command' });

            const removeUnassigned = f.permissions.removePermission({
                roleId,
                permissionId: 'crm:contact.write',
                authenticatedOperator: f.operator,
            });
            expect(removeUnassigned).toMatchObject({ reasonCode: 'permission-not-assigned' });
            expect(
                f.permissions.removePermission({ roleId, permissionId: 'crm:contact.read', authenticatedOperator: f.operator })
            ).toMatchObject({ status: 'completed' });
            expect(f.permissions.addPermission({ roleId: 'missing', permissionId: 'crm:contact.read', authenticatedOperator: f.operator })).toMatchObject({
                reasonCode: 'role-not-found',
            });
            expect(f.permissions.addPermission({ roleId, permissionId: 'crm:contact.read', authenticatedOperator: f.plainUser })).toMatchObject({
                reasonCode: 'actor-not-authorized',
            });

            const events = f.audit().filter(e => String(e.action).includes('permission'));
            expect(events.map(e => [e.action, e.reasonCode, e.permissionId])).toEqual([
                ['authorization.role.permission_added', 'completed', 'crm:contact.read'],
                ['authorization.role.permission_change_denied', 'permission-already-assigned', 'crm:contact.read'],
                ['authorization.role.permission_change_denied', 'permission-not-found', 'crm:contact.admin'],
                ['authorization.role.permission_change_denied', 'permission-not-found', 'erp:invoice.read'],
                ['authorization.role.permission_change_denied', 'permission-not-found', 'bc-iam:role.manage'],
                ['authorization.role.permission_change_denied', 'invalid-command', undefined],
                ['authorization.role.permission_change_denied', 'permission-not-assigned', 'crm:contact.write'],
                ['authorization.role.permission_removed', 'completed', 'crm:contact.read'],
                ['authorization.role.permission_change_denied', 'role-not-found', undefined], // unresolved role: nothing attempted is recorded
                ['authorization.role.permission_change_denied', 'actor-not-authorized', undefined],
            ]);
        });
    });

    it('keeps one effect per PermissionId and treats Deny rules as their own audited family', () => {
        withFixture(f => {
            const roleId = f.newRole();
            const input = (permissionId: string) => ({ roleId, permissionId, authenticatedOperator: f.operator });

            f.permissions.addPermission(input('crm:contact.read'));
            // A Deny only needs an imported PermissionId; customer approval is not required to forbid something.
            expect(f.permissions.addDeny(input('crm:contact.admin'))).toMatchObject({ status: 'completed' });
            expect(f.permissions.addDeny(input('crm:contact.admin'))).toMatchObject({ reasonCode: 'deny-already-exists' });
            expect(f.permissions.addDeny(input('crm:contact.read'))).toMatchObject({ reasonCode: 'invalid-command' }); // already allowed
            expect(f.permissions.addPermission(input('crm:contact.admin'))).toMatchObject({ reasonCode: 'permission-not-found' });
            expect(f.permissions.addDeny(input('erp:invoice.read'))).toMatchObject({ reasonCode: 'permission-not-found' });
            expect(f.permissions.removeDeny(input('crm:contact.read'))).toMatchObject({ reasonCode: 'deny-not-found' }); // it is an allow
            expect(f.permissions.removePermission(input('crm:contact.admin'))).toMatchObject({ reasonCode: 'permission-not-assigned' }); // it is a deny
            expect(f.permissions.removeDeny(input('crm:contact.admin'))).toMatchObject({ status: 'completed' });

            expect(f.runtime.runInTransaction(tx => tx.roles.findRole(roleId))).toMatchObject({
                permissionIds: ['crm:contact.read'],
                deniedPermissionIds: [],
            });
            const denyEvents = f.audit().filter(e => String(e.action).includes('.deny_'));
            expect(denyEvents.map(e => [e.action, e.reasonCode, (e.subject as { type: string } | undefined)?.type])).toEqual([
                ['authorization.role.deny_created', 'completed', 'role-deny-rule'],
                ['authorization.role.deny_creation_denied', 'deny-already-exists', 'role-deny-rule'],
                ['authorization.role.deny_creation_denied', 'invalid-command', 'role-deny-rule'],
                ['authorization.role.deny_creation_denied', 'permission-not-found', 'role-deny-rule'],
                ['authorization.role.deny_deletion_denied', 'deny-not-found', 'role-deny-rule'],
                ['authorization.role.deny_deleted', 'completed', 'role-deny-rule'],
            ]);
        });
    });

    it('assigns and unassigns users and machine principals only inside the role owner scope', () => {
        withFixture(f => {
            const alphaRole = f.newRole();
            const parisRole = f.newRole(PARIS_ROLE, 'Paris team');
            const betaRole = f.newRole({ kind: 'customer', customerId: BETA }, 'Beta admin');
            const user = (userId: string) => ({ kind: 'user', userId }) as const;
            const machine = { kind: 'machine-principal', servicePrincipalId: MACHINE_ID } as const;
            const assign = (roleId: string, principal: unknown) =>
                f.assignments.assignRole({ roleId, principal: principal as never, authenticatedOperator: f.operator });

            expect(assign(alphaRole, user('member'))).toEqual({
                status: 'completed',
                value: { roleId: alphaRole, principalKind: 'user', principalId: 'member' },
            });
            expect(assign(alphaRole, user('member'))).toMatchObject({ reasonCode: 'assignment-already-exists' });
            expect(assign(alphaRole, user('outsider'))).toMatchObject({ reasonCode: 'scope-unavailable' }); // no membership
            expect(assign(alphaRole, user('ghost'))).toMatchObject({ reasonCode: 'principal-unavailable' });
            expect(assign(alphaRole, user('suspended-user'))).toMatchObject({ reasonCode: 'principal-unavailable' });
            expect(assign(parisRole, user('member'))).toMatchObject({ status: 'completed' });
            expect(assign(parisRole, user('alpha-only'))).toMatchObject({ reasonCode: 'scope-unavailable' }); // no tenant membership
            expect(assign(alphaRole, machine)).toMatchObject({ status: 'completed' });
            expect(assign(betaRole, machine)).toMatchObject({ reasonCode: 'scope-unavailable' }); // bound to Alpha
            expect(assign(alphaRole, { kind: 'machine-principal', servicePrincipalId: '018f47a2-7b3c-7def-8abc-00000000a999' })).toMatchObject({
                reasonCode: 'principal-unavailable',
            });
            expect(assign(alphaRole, { kind: 'user' })).toMatchObject({ reasonCode: 'invalid-command' });
            expect(assign(alphaRole, user('member'))).toMatchObject({ reasonCode: 'assignment-already-exists' });
            expect(
                f.assignments.assignRole({ roleId: alphaRole, principal: user('alpha-only'), authenticatedOperator: f.plainUser })
            ).toMatchObject({ reasonCode: 'actor-not-authorized' });

            expect(f.runtime.runInTransaction(tx => tx.roles.hasUserRoleAssignment('member', alphaRole))).toBe(true);
            expect(f.runtime.runInTransaction(tx => tx.roles.hasServicePrincipalRoleAssignment(MACHINE_ID, alphaRole))).toBe(true);

            const unassign = (roleId: string, principal: unknown) =>
                f.assignments.unassignRole({ roleId, principal: principal as never, authenticatedOperator: f.operator });

            expect(unassign(alphaRole, user('member'))).toMatchObject({ status: 'completed' });
            expect(unassign(alphaRole, user('member'))).toMatchObject({ reasonCode: 'assignment-not-found' });
            expect(unassign(alphaRole, machine)).toMatchObject({ status: 'completed' });
            expect(unassign('missing', machine)).toMatchObject({ reasonCode: 'role-not-found' });
            expect(f.runtime.runInTransaction(tx => tx.roles.hasUserRoleAssignment('member', alphaRole))).toBe(false);

            const created = f.audit().find(e => e.action === 'authorization.role.assignment_created');
            expect(created).toMatchObject({
                actor: { kind: 'platform-operator', id: OPERATOR_ID },
                subject: { type: 'role-assignment', id: alphaRole },
                scope: { customerId: ALPHA },
                principalKind: 'user',
                principalId: 'member',
            });
            const denial = f.audit().find(e => e.reasonCode === 'principal-unavailable');
            expect(denial).not.toHaveProperty('principalId'); // unresolved principals are never recorded
            expect(f.audit().find(e => e.action === 'authorization.role.assignment_deleted' && (e as { principalKind?: string }).principalKind === 'machine-principal')).toBeDefined();
            expect(JSON.stringify(f.audit())).not.toMatch(/secret|token/i);
        });
    });

    it('records the http origin on every success and denial only when the caller says so', () => {
        withFixture(f => {
            const http = { origin: 'http' as const, authenticatedOperator: f.operator };
            const created = f.roles.createRole({ name: 'Http role', ownerScope: ALPHA_ROLE, ...http });

            if (created.status !== 'completed') {
                throw new Error('expected the role to be created');
            }

            const roleId = created.value.roleId;
            const outcomes = [
                f.permissions.addPermission({ roleId, permissionId: 'crm:contact.read', ...http }),
                f.permissions.addDeny({ roleId, permissionId: 'crm:contact.admin', ...http }),
                f.assignments.assignRole({ roleId, principal: { kind: 'user', userId: 'member' }, ...http }),
                f.assignments.unassignRole({ roleId, principal: { kind: 'user', userId: 'member' }, ...http }),
                f.permissions.removeDeny({ roleId, permissionId: 'crm:contact.admin', ...http }),
                f.permissions.removePermission({ roleId, permissionId: 'crm:contact.read', ...http }),
                f.roles.deleteRole({ roleId, ...http }),
                f.roles.createRole({ name: 'Denied', ownerScope: ALPHA_ROLE, ...http, authenticatedOperator: f.plainUser }),
            ];

            expect(outcomes.map(outcome => outcome.status)).toEqual([...Array(7).fill('completed'), 'denied']);
            expect(f.audit().map(event => event.origin)).toEqual(Array(9).fill('http')); // creation + 7 changes + 1 denial

            f.newRole(ALPHA_ROLE, 'Internal role');
            expect(f.audit().at(-1)?.origin).toBe('internal');
        });
    });

    it('commits role state with its audit event, or neither', () => {
        withFixture(f => {
            f.writer.connectionForInfrastructure.exec(`
                CREATE TRIGGER reject_test_outbox_insert BEFORE INSERT ON outbox_events
                BEGIN SELECT RAISE(ABORT, 'test outbox unavailable'); END;
            `);

            expect(() => f.roles.createRole({ name: 'Atomic', ownerScope: ALPHA_ROLE, authenticatedOperator: f.operator })).toThrow(
                'test outbox unavailable'
            );
            expect(f.roleCount()).toBe(0);
            expect(f.roles.createRole({ name: 'Atomic', ownerScope: { kind: 'platform' } as never, authenticatedOperator: f.operator })).toEqual({
                status: 'denied',
                reasonCode: 'invalid-command',
                auditPersisted: false,
            });
        });
    });
});

type Fixture = ReturnType<typeof createFixture>;

const createFixture = (runtime: SqliteApplicationRuntime, writer: SqliteUnitOfWorkAdapter<undefined>) => {
    let nowMs = NOW_MS;
    let counter = 0;
    const uuidV7 = {
        generate: () => parseUuidV7(`018f47a2-7b3c-7def-8abc-${(++counter).toString(16).padStart(12, '0')}`),
    };
    const clock = { now: () => parseUnixTimestampSeconds(nowMs / 1_000) };
    const auditEvents = new CatalogRoleManagementAuditEventFactoryAdapter(uuidV7);
    const roles = new ManageRolesService(runtime, clock, uuidV7, auditEvents, 0);
    const permissions = new ManageRolePermissionsService(runtime, clock, auditEvents, 0);
    const assignments = new ManageRoleAssignmentsService(runtime, clock, auditEvents, 0);
    const operator = principal(OPERATOR_ID, '018f47a2-7b3c-7def-8abc-00000000b001');
    const plainUser = principal(PLAIN_USER_ID, '018f47a2-7b3c-7def-8abc-00000000b002');
    const audit = (): readonly Record<string, unknown>[] =>
        (
            writer.connectionForInfrastructure
                .prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, rowid')
                .all() as readonly { payload_json: string }[]
        ).map(row => JSON.parse(row.payload_json) as Record<string, unknown>);

    return {
        runtime,
        writer,
        roles,
        permissions,
        assignments,
        operator,
        plainUser,
        audit,
        setNowMs: (value: number) => {
            nowMs = value;
        },
        roleCount: () =>
            (writer.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM roles').get() as { count: number }).count,
        newRole: (ownerScope: unknown = ALPHA_ROLE, name = 'Sales admin'): string => {
            const result = roles.createRole({ name, ownerScope: ownerScope as never, authenticatedOperator: operator });

            if (result.status !== 'completed') {
                throw new Error('fixture role creation failed');
            }

            return result.value.roleId;
        },
    };
};

const withFixture = (run: (fixture: Fixture) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-role-management-'));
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

const principal = (userId: string, sessionId: string): AuthenticatedCustomerPrincipal =>
    Object.freeze({
        userId,
        sessionId: parseUuidV7(sessionId),
        customerId: ALPHA,
        userSecurityEpoch: 0,
        accessTokenExpiresAtMs: 1_500_000,
        sessionVersion: 0,
        authenticationConnectionId: 'test-connection',
        authenticationEvidence: Object.freeze({
            proof: Object.freeze({ version: 1, method: 'webauthn', uv: true, authenticated_at_ms: 900_000 }),
            timestampPrecisionMs: 1_000,
        }),
    }) as AuthenticatedCustomerPrincipal;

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

    for (const [userId, status] of [
        [OPERATOR_ID, 'active'],
        [PLAIN_USER_ID, 'active'],
        ['member', 'active'],
        ['outsider', 'active'],
        ['alpha-only', 'active'],
        ['suspended-user', 'suspended'],
    ] as const) {
        db.prepare("INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, ?, 0, 1, 1)").run(userId, status);
    }

    db.prepare("INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms) VALUES (?, 'active', 1, NULL)").run(OPERATOR_ID);

    for (const userId of [OPERATOR_ID, PLAIN_USER_ID, 'member', 'alpha-only', 'suspended-user']) {
        db.prepare("INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, 'active', 1, 1)").run(userId, ALPHA);
    }

    db.prepare("INSERT INTO tenant_memberships (user_id, customer_id, tenant_id, created_at_ms) VALUES ('member', ?, 'paris', 1)").run(ALPHA);

    for (const [userId, sessionId] of [
        [OPERATOR_ID, '018f47a2-7b3c-7def-8abc-00000000b001'],
        [PLAIN_USER_ID, '018f47a2-7b3c-7def-8abc-00000000b002'],
    ] as const) {
        db.prepare(`
            INSERT INTO sessions (
                session_id, user_id, customer_id, user_security_epoch, created_at_ms, last_activity_at_ms,
                idle_timeout_ms, idle_expires_at_ms, absolute_expires_at_ms, revoked_at_ms, version, authentication_connection_id
            ) VALUES (?, ?, ?, 0, 100000, 100000, 1800000, 1900000, 2000000, NULL, 0, 'test-connection')
        `).run(sessionId, userId, ALPHA);
        db.prepare(`
            INSERT INTO session_authentication_evidence (
                session_id, proof_version, proof_method, proof_user_verified, authenticated_at_ms, timestamp_precision_ms
            ) VALUES (?, 1, 'webauthn', 1, 900000, 1000)
        `).run(sessionId);
    }

    db.prepare(
        'INSERT INTO service_principals (service_principal_id, customer_id, is_active, created_at_ms, updated_at_ms) VALUES (?, ?, 1, 1, 1)'
    ).run(MACHINE_ID, ALPHA);
    db.prepare(`
        INSERT INTO permission_catalogs (
            catalog_namespace, resource_identifier, catalog_version, manifest_sha256, imported_at_ms, imported_by_operator_user_id
        ) VALUES ('crm', 'https://api.example.test/crm', 1, ?, 1, ?)
    `).run('b'.repeat(64), OPERATOR_ID);
    db.prepare(
        "INSERT INTO permission_catalog_entries (catalog_namespace, permission_id) VALUES ('crm', 'crm:contact.read'), ('crm', 'crm:contact.write'), ('crm', 'crm:contact.admin')"
    ).run();
    runtime.runInTransaction(tx =>
        tx.permissionCatalogs.replaceCustomerApproval({
            customerId: ALPHA,
            catalogNamespace: 'crm',
            permissionIds: ['crm:contact.read', 'crm:contact.write'],
            approvedAtMs: 1,
            approvedByOperatorUserId: OPERATOR_ID,
        })
    );
};
