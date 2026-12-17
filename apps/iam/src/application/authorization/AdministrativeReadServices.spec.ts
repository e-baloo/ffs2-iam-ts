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
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from '../../adapters/outbound/sqlite/SqliteMigrations';
import { SqliteMigrationRunner } from '../../adapters/outbound/sqlite/SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseCustomerId, parseTenantId } from '../../domain/identifiers';
import { createTenantKey } from '../../domain/organization';
import { ListMembershipsService } from './ListMembershipsService';
import { ListRoleAssignmentsService } from './ListRoleAssignmentsService';
import { ReadCustomerRoleService } from './ReadCustomerRoleService';

const ALPHA = '1000000001';
const BETA = '1000000002';
const PRINCIPAL = '01890000-0000-7000-8000-000000000001';

describe('ListMembershipsService', () => {
    it('lists only the caller\'s customer, by internal user id, with membership status', () => {
        withDatabase(runtime => {
            const service = new ListMembershipsService(runtime);

            expect(service.listCustomerMemberships({ customerId: ALPHA })).toEqual({
                items: [
                    { user_id: 'user-a', label: 'Alice Martin', status: 'active', created_at_ms: 10 },
                    { user_id: 'user-b', label: null, status: 'suspended', created_at_ms: 11 },
                ],
                pagination: { page: 1, page_size: 25, total_items: 2, total_pages: 1 },
            });
            expect(service.listCustomerMemberships({ customerId: BETA }).items.map(item => item.user_id)).toEqual(['user-b']);
            expect(JSON.stringify(service.listCustomerMemberships({ customerId: ALPHA }))).not.toMatch(/issuer|subject|external/i);
            // Each customer sees only its own label for a shared User.
            expect(service.listCustomerMemberships({ customerId: BETA }).items).toEqual([
                { user_id: 'user-b', label: 'Bob chez Beta', status: 'active', created_at_ms: 11 },
            ]);
            expect(JSON.stringify(service.listCustomerMemberships({ customerId: ALPHA }))).not.toContain('Bob chez Beta');
        });
    });

    it('pages customer memberships deterministically and rejects page requests outside the contract', () => {
        withDatabase(runtime => {
            const service = new ListMembershipsService(runtime);

            expect(service.listCustomerMemberships({ customerId: ALPHA, page: 2, page_size: 10 }).items).toEqual([]);
            expect(service.listCustomerMemberships({ customerId: ALPHA, page: 2, page_size: 10 }).pagination.total_pages).toBe(1);

            for (const request of [{ page: 0 }, { page_size: 9 }, { page_size: 101 }]) {
                expect(() => service.listCustomerMemberships({ customerId: ALPHA, ...request })).toThrow(TypeError);
            }
        });
    });

    it('searches member labels by case- and accent-insensitive literal substring, before counting and paging', () => {
        withDatabase(runtime => {
            const service = new ListMembershipsService(runtime);
            const found = (q: string, customerId = ALPHA) =>
                service.listCustomerMemberships({ customerId, q }).items.map(item => item.user_id);

            expect(found('alice')).toEqual(['user-a']);
            expect(found('MARTIN')).toEqual(['user-a']);
            expect(found('ice mar')).toEqual(['user-a']);
            expect(found('alicé')).toEqual(['user-a']);
            expect(found('zz')).toEqual([]);
            expect(service.listCustomerMemberships({ customerId: ALPHA, q: 'alice' }).pagination).toEqual({
                page: 1,
                page_size: 25,
                total_items: 1,
                total_pages: 1,
            });
            // The filter narrows the total too, not only the page.
            expect(service.listCustomerMemberships({ customerId: ALPHA, q: 'zz', page: 1, page_size: 10 }).pagination.total_items).toBe(0);
        });
    });

    it('treats wildcard characters literally and never matches a label chosen by another customer', () => {
        withDatabase(runtime => {
            const service = new ListMembershipsService(runtime);

            for (const q of ['%%', '__', 'a%', '_l', '%a']) {
                expect(service.listCustomerMemberships({ customerId: ALPHA, q }).items, q).toEqual([]);
            }

            // user-b is labelled only by Beta; Alpha cannot find them by that label, Beta can.
            expect(service.listCustomerMemberships({ customerId: ALPHA, q: 'beta' }).items).toEqual([]);
            expect(service.listCustomerMemberships({ customerId: BETA, q: 'chez beta' }).items.map(item => item.user_id)).toEqual(['user-b']);
            // A member with no label never matches any term.
            expect(service.listCustomerMemberships({ customerId: ALPHA, q: 'user' }).items).toEqual([]);
        });
    });

    it('searches a tenant\'s members by their customer label and rejects invalid terms', () => {
        withDatabase(runtime => {
            const service = new ListMembershipsService(runtime);

            expect(service.listTenantMemberships({ customerId: ALPHA, tenantId: 'paris', q: 'ALICE' })?.items.map(item => item.user_id)).toEqual(['user-a']);
            expect(service.listTenantMemberships({ customerId: ALPHA, tenantId: 'paris', q: 'bob' })?.pagination.total_items).toBe(0);
            // An unknown tenant stays undefined regardless of the term.
            expect(service.listTenantMemberships({ customerId: ALPHA, tenantId: 'nowhere', q: 'alice' })).toBeUndefined();

            for (const q of ['', 'a', ' ab', 'x'.repeat(101)]) {
                expect(() => service.listCustomerMemberships({ customerId: ALPHA, q }), q).toThrow(TypeError);
                expect(() => service.listTenantMemberships({ customerId: ALPHA, tenantId: 'paris', q }), q).toThrow(TypeError);
            }
        });
    });

    it('lists a tenant of the caller\'s customer, and treats another customer\'s, unknown and malformed tenants alike', () => {
        withDatabase(runtime => {
            const service = new ListMembershipsService(runtime);

            expect(service.listTenantMemberships({ customerId: ALPHA, tenantId: 'paris' })).toEqual({
                items: [{ user_id: 'user-a', label: 'Alice Martin', created_at_ms: 12 }],
                pagination: { page: 1, page_size: 25, total_items: 1, total_pages: 1 },
            });
            // Same tenant slug exists in both customers; each sees only its own members.
            expect(service.listTenantMemberships({ customerId: BETA, tenantId: 'paris' })?.items).toEqual([]);
            // A tenant with no members is an empty page, not a missing tenant.
            expect(service.listTenantMemberships({ customerId: ALPHA, tenantId: 'lyon' })?.pagination.total_items).toBe(0);
            expect(service.listTenantMemberships({ customerId: ALPHA, tenantId: 'nowhere' })).toBeUndefined();
            expect(service.listTenantMemberships({ customerId: BETA, tenantId: 'lyon' })).toBeUndefined();
            expect(service.listTenantMemberships({ customerId: ALPHA, tenantId: 'Not A Tenant!' })).toBeUndefined();
        });
    });
});

describe('ListRoleAssignmentsService', () => {
    it('lists the users and machine principals holding a role of the caller\'s customer, ordered by kind then id', () => {
        withDatabase(runtime => {
            const service = new ListRoleAssignmentsService(runtime);

            expect(service.execute({ customerId: ALPHA, roleId: 'r-alpha' })).toEqual({
                items: [
                    { principal_kind: 'machine-principal', principal_id: PRINCIPAL, label: null, created_at_ms: 21 },
                    { principal_kind: 'user', principal_id: 'user-a', label: 'Alice Martin', created_at_ms: 20 },
                    // user-b has a Beta label but none in Alpha, the role's owner: it is not borrowed.
                    { principal_kind: 'user', principal_id: 'user-b', label: null, created_at_ms: 22 },
                ],
                pagination: { page: 1, page_size: 25, total_items: 3, total_pages: 1 },
            });
            // A tenant-scoped role of the same customer is in scope too.
            expect(service.execute({ customerId: ALPHA, roleId: 'r-paris' })?.items).toEqual([
                { principal_kind: 'user', principal_id: 'user-a', label: 'Alice Martin', created_at_ms: 23 },
            ]);
        });
    });

    it('answers identically for unknown roles and for roles of another customer or the platform', () => {
        withDatabase(runtime => {
            const service = new ListRoleAssignmentsService(runtime);

            expect(service.execute({ customerId: ALPHA, roleId: 'r-beta' })).toBeUndefined();
            expect(service.execute({ customerId: ALPHA, roleId: 'r-platform' })).toBeUndefined();
            expect(service.execute({ customerId: ALPHA, roleId: 'does-not-exist' })).toBeUndefined();
            expect(service.execute({ customerId: BETA, roleId: 'r-alpha' })).toBeUndefined();
            expect(service.execute({ customerId: BETA, roleId: 'r-beta' })?.pagination.total_items).toBe(0);
        });
    });

    it('pages assignments across both principal kinds and rejects invalid page requests', () => {
        withDatabase(runtime => {
            const service = new ListRoleAssignmentsService(runtime);
            const page = service.execute({ customerId: ALPHA, roleId: 'r-alpha', page: 2, page_size: 10 });

            expect(page?.items).toEqual([]);
            expect(page?.pagination.total_items).toBe(3);
            expect(() => service.execute({ customerId: ALPHA, roleId: 'r-alpha', page_size: 9 })).toThrow(TypeError);
        });
    });
});

describe('ReadCustomerRoleService', () => {
    it('returns the detail of a customer role with exact counts, and of a tenant role with its tenant', () => {
        withDatabase(runtime => {
            const service = new ReadCustomerRoleService(runtime);

            expect(service.getRole({ customerId: ALPHA, roleId: 'r-rules' })).toEqual({
                id: 'r-rules',
                name: 'rules-role',
                scope: { kind: 'customer' },
                allow_count: 3,
                deny_count: 1,
                created_at_ms: 5,
                updated_at_ms: 5,
            });
            expect(service.getRole({ customerId: ALPHA, roleId: 'r-paris' })).toMatchObject({
                scope: { kind: 'tenant', tenant_id: 'paris' },
                allow_count: 0,
                deny_count: 0,
            });
        });
    });

    it('answers identically for unknown roles and for roles of another customer or the platform', () => {
        withDatabase(runtime => {
            const service = new ReadCustomerRoleService(runtime);

            for (const [customerId, roleId] of [
                [ALPHA, 'r-beta'],
                [ALPHA, 'r-platform'],
                [ALPHA, 'does-not-exist'],
                [BETA, 'r-alpha'],
                [BETA, 'r-paris'],
            ] as const) {
                expect(service.getRole({ customerId, roleId }), roleId).toBeUndefined();
                expect(service.listRolePermissions({ customerId, roleId }), roleId).toBeUndefined();
            }
        });
    });

    it('lists the exact rules ordered by PermissionId and pages them without clamping', () => {
        withDatabase(runtime => {
            const service = new ReadCustomerRoleService(runtime);

            expect(service.listRolePermissions({ customerId: ALPHA, roleId: 'r-rules' })).toEqual({
                items: [
                    { permission_id: 'bc-iam:role.read', effect: 'allow' },
                    { permission_id: 'bc-orders:order.delete', effect: 'deny' },
                    { permission_id: 'bc-orders:order.read', effect: 'allow' },
                    { permission_id: 'bc-orders:order.write', effect: 'allow' },
                ],
                pagination: { page: 1, page_size: 25, total_items: 4, total_pages: 1 },
            });
            expect(service.listRolePermissions({ customerId: ALPHA, roleId: 'r-rules', page: 2, page_size: 10 })).toEqual({
                items: [],
                pagination: { page: 2, page_size: 10, total_items: 4, total_pages: 1 },
            });
            expect(service.listRolePermissions({ customerId: ALPHA, roleId: 'r-alpha' })?.pagination.total_items).toBe(0);

            for (const request of [{ page: 0 }, { page_size: 9 }, { page_size: 101 }]) {
                expect(() => service.listRolePermissions({ customerId: ALPHA, roleId: 'r-rules', ...request })).toThrow(TypeError);
            }
        });
    });
});

const withDatabase = (run: (runtime: SqliteApplicationRuntime) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-admin-reads-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        const db = bootstrap.connectionForInfrastructure;
        const user = db.prepare('INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?)');
        user.run('user-a', 'active', 1, 1);
        user.run('user-b', 'active', 1, 1);
        const customer = db.prepare('INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?)');
        customer.run(ALPHA, 'Customer Alpha', 'active', 1, 1);
        customer.run(BETA, 'Customer Beta', 'active', 1, 1);
        const tenant = db.prepare('INSERT INTO tenant_refs (customer_id, tenant_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?)');
        tenant.run(ALPHA, 'paris', 'Paris', 'active', 1, 1);
        tenant.run(ALPHA, 'lyon', 'Lyon', 'active', 1, 1);
        tenant.run(BETA, 'paris', 'Paris', 'active', 1, 1);
        const membership = db.prepare('INSERT INTO customer_memberships (user_id, customer_id, status, display_label, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?)');
        membership.run('user-a', ALPHA, 'active', 'Alice Martin', 10, 10);
        membership.run('user-b', ALPHA, 'suspended', null, 11, 11);
        // The same User, named differently by another customer: that label must never reach Alpha.
        membership.run('user-b', BETA, 'active', 'Bob chez Beta', 11, 11);
        db.prepare('INSERT INTO tenant_memberships (user_id, customer_id, tenant_id, created_at_ms) VALUES (?, ?, ?, ?)').run('user-a', ALPHA, 'paris', 12);
        db.prepare('INSERT INTO service_principals (service_principal_id, customer_id, is_active, created_at_ms, updated_at_ms) VALUES (?, ?, 1, ?, ?)').run(PRINCIPAL, ALPHA, 1, 1);
    } finally {
        bootstrap.close();
    }

    const runtime = new SqliteApplicationRuntime(filename);

    try {
        runtime.runInTransaction(tx => {
            const alpha = parseCustomerId(ALPHA);
            const beta = parseCustomerId(BETA);
            const parisScope = { kind: 'tenant' as const, tenantKey: createTenantKey(alpha, parseTenantId('paris')) };
            const role = (roleId: string, name: string, scope: Parameters<typeof tx.roles.createRole>[0]['scope']) =>
                tx.roles.createRole({ roleId, name, scope, permissionIds: [], deniedPermissionIds: [], createdAtMs: 1 });

            role('r-alpha', 'alpha-role', { kind: 'customer', customerId: alpha });
            tx.roles.createRole({
                roleId: 'r-rules',
                name: 'rules-role',
                scope: { kind: 'customer', customerId: alpha },
                permissionIds: ['bc-iam:role.read', 'bc-orders:order.read', 'bc-orders:order.write'],
                deniedPermissionIds: ['bc-orders:order.delete'],
                createdAtMs: 5,
            });
            role('r-paris', 'paris-role', parisScope);
            role('r-beta', 'beta-role', { kind: 'customer', customerId: beta });
            role('r-platform', 'platform-role', { kind: 'platform' });
            tx.roles.assignRoleToUser({ userId: 'user-a', roleId: 'r-alpha', scope: { kind: 'customer', customerId: alpha }, createdAtMs: 20 });
            tx.roles.assignRoleToServicePrincipal({ servicePrincipalId: PRINCIPAL, customerId: ALPHA, roleId: 'r-alpha', scope: { kind: 'customer', customerId: alpha }, createdAtMs: 21 });
            tx.roles.assignRoleToUser({ userId: 'user-b', roleId: 'r-alpha', scope: { kind: 'customer', customerId: alpha }, createdAtMs: 22 });
            tx.roles.assignRoleToUser({ userId: 'user-a', roleId: 'r-paris', scope: parisScope, createdAtMs: 23 });
        });
        run(runtime);
    } finally {
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
