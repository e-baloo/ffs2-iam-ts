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
import type { AuthorizationScope } from '../../../domain/authorization/AuthorizationScope';
import { evaluateScopedRolePermission } from '../../../domain/authorization/ScopedRbac';
import { parseCustomerId, parseTenantId } from '../../../domain/identifiers';
import { createTenantKey } from '../../../domain/organization';
import type { IamTransactionPort } from '../../../application/ports/IamTransactionPort';
import { SqliteApplicationRuntime } from './SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from './SqliteMigrations';
import { SqliteMigrationRunner } from './SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from './SqliteUnitOfWorkAdapter';

const alpha = parseCustomerId('1000000001');
const beta = parseCustomerId('1000000002');
const platform: AuthorizationScope = { kind: 'platform' };
const alphaScope: AuthorizationScope = { kind: 'customer', customerId: alpha };
const betaScope: AuthorizationScope = { kind: 'customer', customerId: beta };
const parisScope: AuthorizationScope = {
    kind: 'tenant',
    tenantKey: createTenantKey(alpha, parseTenantId('paris')),
};
const unknownTenantScope: AuthorizationScope = {
    kind: 'tenant',
    tenantKey: createTenantKey(alpha, parseTenantId('nowhere')),
};
const principalId = '01890000-0000-7000-8000-000000000001';
const permission = (id: string) => ({ id, allowedScopes: ['platform', 'customer', 'tenant'] as const });

describe('SQLite role repository', () => {
    it('starts empty after migration: no role is predefined or seeded', () => {
        withSeededDatabase(runtime => {
            expect(runtime.runInTransaction(tx => tx.roles.findRole('anything'))).toBeUndefined();
            expect(
                runtime.runInTransaction(tx => tx.roles.loadUserRoleFacts('user-1', alphaScope))
            ).toEqual({ roles: [], assignments: [] });
        });
    });

    it('round-trips a role with exact allow and deny permissions at each scope level', () => {
        withSeededDatabase(runtime => {
            runtime.runInTransaction(tx => {
                tx.roles.createRole(role('r-platform', 'operator', platform, ['iam:users.read'], []));
                tx.roles.createRole(role('r-customer', 'admin', alphaScope, ['iam:users.read', 'iam:roles.write'], ['crm:orders.delete']));
                tx.roles.createRole(role('r-tenant', 'reader', parisScope, ['crm:orders.read'], []));
            });

            expect(runtime.runInTransaction(tx => tx.roles.findRole('r-customer'))).toEqual({
                id: 'r-customer',
                scope: alphaScope,
                permissionIds: ['iam:roles.write', 'iam:users.read'],
                deniedPermissionIds: ['crm:orders.delete'],
            });
            expect(runtime.runInTransaction(tx => tx.roles.findRole('r-platform'))?.scope).toEqual(platform);
            expect(runtime.runInTransaction(tx => tx.roles.findRole('r-tenant'))?.scope).toEqual(parisScope);
        });
    });

    it('feeds the scoped RBAC evaluator: allow, missing grant, other scope and explicit deny', () => {
        withSeededDatabase(runtime => {
            runtime.runInTransaction(tx => {
                tx.roles.createRole(role('r-a', 'a', alphaScope, ['crm:orders.read', 'crm:orders.delete'], []));
                tx.roles.createRole(role('r-b', 'b', alphaScope, [], ['crm:orders.delete']));
                tx.roles.assignRoleToUser({ userId: 'user-1', roleId: 'r-a', scope: alphaScope, createdAtMs: 2 });
            });

            const decide = (permissionId: string, scope: AuthorizationScope): boolean | string => {
                const facts = runtime.runInTransaction(tx => tx.roles.loadUserRoleFacts('user-1', scope));
                const decision = evaluateScopedRolePermission({
                    principalId: 'user-1',
                    permissionId,
                    scope,
                    permissions: [permission('crm:orders.read'), permission('crm:orders.delete'), permission('crm:orders.write')],
                    ...facts,
                });

                return decision.allowed ? true : decision.reason;
            };

            expect(decide('crm:orders.read', alphaScope)).toBe(true);
            expect(decide('crm:orders.write', alphaScope)).toBe('permission-not-in-role');
            expect(decide('crm:orders.read', betaScope)).toBe('no-role-assignment');

            runtime.runInTransaction(tx =>
                tx.roles.assignRoleToUser({ userId: 'user-1', roleId: 'r-b', scope: alphaScope, createdAtMs: 3 })
            );
            expect(decide('crm:orders.delete', alphaScope)).toBe('explicit-deny');
            expect(decide('crm:orders.read', alphaScope)).toBe(true);
        });
    });

    it('loads principal facts only for the requested concrete scope', () => {
        withSeededDatabase(runtime => {
            runtime.runInTransaction(tx => {
                tx.roles.createRole(role('r-customer', 'c', alphaScope, ['crm:orders.read'], []));
                tx.roles.createRole(role('r-tenant', 't', parisScope, ['crm:orders.write'], []));
                tx.roles.assignRoleToServicePrincipal({
                    servicePrincipalId: principalId,
                    customerId: alpha,
                    roleId: 'r-customer',
                    scope: alphaScope,
                    createdAtMs: 2,
                });
                tx.roles.assignRoleToServicePrincipal({
                    servicePrincipalId: principalId,
                    customerId: alpha,
                    roleId: 'r-tenant',
                    scope: parisScope,
                    createdAtMs: 2,
                });
            });

            const customerFacts = runtime.runInTransaction(tx => tx.roles.loadServicePrincipalRoleFacts(principalId, alphaScope));
            const tenantFacts = runtime.runInTransaction(tx => tx.roles.loadServicePrincipalRoleFacts(principalId, parisScope));

            expect(customerFacts.assignments.map(a => a.roleId)).toEqual(['r-customer']);
            expect(tenantFacts.assignments.map(a => a.roleId)).toEqual(['r-tenant']);
            expect(
                runtime.runInTransaction(tx => tx.roles.loadServicePrincipalRoleFacts(principalId, betaScope)).assignments
            ).toEqual([]);
        });
    });

    it('rejects structurally invalid roles through input checks and database constraints', () => {
        withSeededDatabase(runtime => {
            const create = (input: ReturnType<typeof role>) => () => runtime.runInTransaction(tx => tx.roles.createRole(input));

            runtime.runInTransaction(tx => tx.roles.createRole(role('r-1', 'admin', alphaScope, ['crm:orders.read'], [])));

            expect(create(role('r-2', 'admin', alphaScope, [], []))).toThrow(); // duplicate name in scope
            expect(create(role('r-1', 'other', alphaScope, [], []))).toThrow(); // duplicate id
            expect(create(role('r-3', 'x', unknownTenantScope, [], []))).toThrow(); // tenant not in projection
            expect(create(role('r-5', 'x', alphaScope, ['crm:orders.read'], ['crm:orders.read']))).toThrow('both allow and deny');
            expect(create(role('r-6', 'x', alphaScope, ['crm:*'], []))).toThrow('invalid');
            expect(create(role('r-7', 'x', alphaScope, ['crm:orders.read', 'crm:orders.read'], []))).toThrow('unique');
            expect(create(role('r-8', ' padded', alphaScope, [], []))).toThrow('invalid');
            expect(create({ ...role('r-9', 'x', alphaScope, [], []), createdAtMs: -1 })).toThrow('timestamp');
            expect(runtime.runInTransaction(tx => tx.roles.findRole('r-5'))).toBeUndefined();
            // The same name is valid in another scope.
            expect(create(role('r-10', 'admin', betaScope, [], []))).not.toThrow();
        });
    });

    it('rejects assignments whose scope differs from the role owner or whose principal is not eligible', () => {
        withSeededDatabase(runtime => {
            runtime.runInTransaction(tx => {
                tx.roles.createRole(role('r-platform', 'op', platform, [], []));
                tx.roles.createRole(role('r-alpha', 'admin', alphaScope, [], []));
                tx.roles.createRole(role('r-beta', 'admin', betaScope, [], []));
            });
            const assignUser = (roleId: string, scope: AuthorizationScope, userId = 'user-1') => () =>
                runtime.runInTransaction(tx => tx.roles.assignRoleToUser({ userId, roleId, scope, createdAtMs: 2 }));
            const assignPrincipal = (roleId: string, scope: AuthorizationScope, customerId: string = alpha) => () =>
                runtime.runInTransaction(tx =>
                    tx.roles.assignRoleToServicePrincipal({ servicePrincipalId: principalId, customerId, roleId, scope, createdAtMs: 2 })
                );

            expect(assignUser('r-alpha', betaScope)).toThrow(); // wrong scope for the role owner
            expect(assignUser('r-alpha', parisScope)).toThrow(); // scope level differs
            expect(assignUser('r-alpha', alphaScope, 'ghost')).toThrow(); // unknown user
            expect(assignUser('missing', alphaScope)).toThrow();
            expect(assignUser('r-platform', platform)).not.toThrow();
            expect(assignUser('r-alpha', alphaScope)).not.toThrow();
            expect(assignUser('r-alpha', alphaScope)).toThrow(); // duplicate

            expect(assignPrincipal('r-platform', platform)).toThrow(); // machines never hold platform roles
            expect(assignPrincipal('r-beta', betaScope)).toThrow(); // foreign-customer role for the principal
            expect(assignPrincipal('r-beta', betaScope, beta)).toThrow(); // principal is not bound to beta
            expect(assignPrincipal('r-alpha', alphaScope)).not.toThrow();
        });
    });

    it('reports exactly the permission IDs still referenced by any role, including explicit denies', () => {
        withSeededDatabase(runtime => {
            runtime.runInTransaction(tx => {
                tx.roles.createRole(role('r-1', 'a', alphaScope, ['crm:orders.read'], ['crm:orders.delete']));
            });

            expect(
                runtime.runInTransaction(tx =>
                    tx.roles.findRoleReferencedPermissionIds(['crm:orders.delete', 'crm:orders.write', 'crm:orders.read', 'crm:orders.read'])
                )
            ).toEqual(['crm:orders.delete', 'crm:orders.read']);
            // Catalog import fencing consults the same role references through the catalog repository port.
            expect(
                runtime.runInTransaction(tx =>
                    tx.permissionCatalogs.findReferencedPermissionIds('crm', ['crm:orders.delete', 'crm:orders.write'])
                )
            ).toEqual(['crm:orders.delete']);
        });
    });

    it('lists only one customer\'s customer-scoped roles, ordered, counted and paged', () => {
        withSeededDatabase(runtime => {
            runtime.runInTransaction(tx => {
                tx.roles.createRole(role('r-platform', 'op', platform, ['crm:orders.read'], []));
                tx.roles.createRole(role('r-tenant', 'paris-reader', parisScope, ['crm:orders.read'], []));
                tx.roles.createRole(role('r-beta', 'beta-admin', betaScope, ['crm:orders.read'], []));
                tx.roles.createRole(role('r-2', 'b-role', alphaScope, ['crm:orders.read', 'crm:orders.write'], ['crm:orders.delete']));
                tx.roles.createRole(role('r-1', 'a-role', alphaScope, [], []));
                tx.roles.createRole(role('r-3', 'c-role', alphaScope, ['crm:orders.read'], []));
            });

            const list = (customerId: string, offset: number, limit: number) =>
                runtime.runInTransaction(tx => tx.roles.listCustomerRoles({ customerId, offset, limit }));

            expect(list(alpha, 0, 10)).toEqual({
                items: [
                    { roleId: 'r-1', name: 'a-role', allowCount: 0, denyCount: 0 },
                    { roleId: 'r-2', name: 'b-role', allowCount: 2, denyCount: 1 },
                    { roleId: 'r-3', name: 'c-role', allowCount: 1, denyCount: 0 },
                ],
                totalItems: 3,
            });
            expect(list(alpha, 1, 1)).toEqual({
                items: [{ roleId: 'r-2', name: 'b-role', allowCount: 2, denyCount: 1 }],
                totalItems: 3,
            });
            expect(list(alpha, 3, 10)).toEqual({ items: [], totalItems: 3 });
            expect(list(beta, 0, 10).items.map(item => item.roleId)).toEqual(['r-beta']);
            expect(list(parseCustomerId('1000000009'), 0, 10)).toEqual({ items: [], totalItems: 0 });
            expect(() => list(alpha, -1, 10)).toThrow(TypeError);
            expect(() => list(alpha, 0, 0)).toThrow(TypeError);
        });
    });

    it('mutates role permissions, assignments and empty-role deletion with exact-effect semantics', () => {
        withSeededDatabase(runtime => {
            runtime.runInTransaction(tx => {
                tx.roles.createRole(role('r-alpha', 'admin', alphaScope, [], []));
            });

            runtime.runInTransaction(tx => {
                expect(tx.roles.findRoleIdByScopeAndName(alphaScope, 'admin')).toBe('r-alpha');
                expect(tx.roles.findRoleIdByScopeAndName(betaScope, 'admin')).toBeUndefined();
                expect(tx.roles.isRoleEmpty('r-alpha')).toBe(true);

                tx.roles.addRolePermission({ roleId: 'r-alpha', permissionId: 'crm:orders.read', effect: 'allow', updatedAtMs: 5 });
                tx.roles.addRolePermission({ roleId: 'r-alpha', permissionId: 'crm:orders.delete', effect: 'deny', updatedAtMs: 5 });
                expect(tx.roles.findRolePermissionEffect('r-alpha', 'crm:orders.read')).toBe('allow');
                expect(tx.roles.findRolePermissionEffect('r-alpha', 'crm:orders.delete')).toBe('deny');
                expect(tx.roles.findRolePermissionEffect('r-alpha', 'crm:orders.write')).toBeUndefined();
                expect(tx.roles.isRoleEmpty('r-alpha')).toBe(false);
                // One effect per exact PermissionId, even with the opposite effect.
                expect(() =>
                    tx.roles.addRolePermission({ roleId: 'r-alpha', permissionId: 'crm:orders.read', effect: 'deny', updatedAtMs: 6 })
                ).toThrow();
            });

            runtime.runInTransaction(tx => {
                expect(
                    tx.roles.removeRolePermission({ roleId: 'r-alpha', permissionId: 'crm:orders.read', effect: 'deny', updatedAtMs: 7 })
                ).toBe(false); // wrong effect removes nothing
                expect(
                    tx.roles.removeRolePermission({ roleId: 'r-alpha', permissionId: 'crm:orders.read', effect: 'allow', updatedAtMs: 7 })
                ).toBe(true);
                expect(
                    tx.roles.removeRolePermission({ roleId: 'r-alpha', permissionId: 'crm:orders.delete', effect: 'deny', updatedAtMs: 0 })
                ).toBe(true); // a skewed clock never moves updated_at before created_at
                expect(tx.roles.isRoleEmpty('r-alpha')).toBe(true);

                tx.roles.assignRoleToUser({ userId: 'user-1', roleId: 'r-alpha', scope: alphaScope, createdAtMs: 8 });
                tx.roles.assignRoleToServicePrincipal({
                    servicePrincipalId: principalId,
                    customerId: alpha,
                    roleId: 'r-alpha',
                    scope: alphaScope,
                    createdAtMs: 8,
                });
                expect(tx.roles.hasUserRoleAssignment('user-1', 'r-alpha')).toBe(true);
                expect(tx.roles.hasServicePrincipalRoleAssignment(principalId, 'r-alpha')).toBe(true);
                expect(tx.roles.isRoleEmpty('r-alpha')).toBe(false);
                expect(() => tx.roles.deleteRole({ roleId: 'r-alpha' })).toThrow(); // still referenced
            });

            runtime.runInTransaction(tx => {
                expect(tx.roles.removeUserRoleAssignment('user-1', 'r-alpha')).toBe(true);
                expect(tx.roles.removeUserRoleAssignment('user-1', 'r-alpha')).toBe(false);
                expect(tx.roles.removeServicePrincipalRoleAssignment(principalId, 'r-alpha')).toBe(true);
                expect(tx.roles.hasUserRoleAssignment('user-1', 'r-alpha')).toBe(false);
                expect(tx.roles.isRoleEmpty('r-alpha')).toBe(true);
                expect(tx.roles.deleteRole({ roleId: 'r-alpha' })).toBe(true);
                expect(tx.roles.deleteRole({ roleId: 'r-alpha' })).toBe(false);
                expect(tx.roles.findRole('r-alpha')).toBeUndefined();
            });
        });
    });

    it('rolls role creation back with its transaction', () => {
        withSeededDatabase(runtime => {
            expect(() =>
                runtime.runInTransaction((tx: IamTransactionPort) => {
                    tx.roles.createRole(role('r-1', 'a', alphaScope, ['crm:orders.read'], []));
                    throw new Error('abort');
                })
            ).toThrow('abort');

            expect(runtime.runInTransaction(tx => tx.roles.findRole('r-1'))).toBeUndefined();
        });
    });
});

const role = (
    roleId: string,
    name: string,
    scope: AuthorizationScope,
    permissionIds: readonly string[],
    deniedPermissionIds: readonly string[]
) => ({ roleId, name, scope, permissionIds, deniedPermissionIds, createdAtMs: 1 });

const withSeededDatabase = (run: (runtime: SqliteApplicationRuntime) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-role-repository-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        const db = bootstrap.connectionForInfrastructure;
        db.prepare('INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?)').run('user-1', 'active', 1, 1);

        const customer = db.prepare(
            'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
        );
        customer.run('1000000001', 'Customer Alpha', 'active', 1, 1);
        customer.run('1000000002', 'Customer Beta', 'active', 1, 1);

        const tenant = db.prepare(
            'INSERT INTO tenant_refs (customer_id, tenant_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?)'
        );
        tenant.run('1000000001', 'paris', 'Paris', 'active', 1, 1);
        tenant.run('1000000002', 'paris', 'Paris', 'active', 1, 1);

        db.prepare(
            'INSERT INTO service_principals (service_principal_id, customer_id, is_active, created_at_ms, updated_at_ms) VALUES (?, ?, 1, ?, ?)'
        ).run(principalId, '1000000001', 1, 1);
    } finally {
        bootstrap.close();
    }

    const runtime = new SqliteApplicationRuntime(filename);

    try {
        run(runtime);
    } finally {
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
