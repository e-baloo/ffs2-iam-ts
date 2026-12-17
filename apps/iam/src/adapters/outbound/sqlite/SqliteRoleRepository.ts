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

import type Database from 'better-sqlite3';
import type { AuthorizationScope } from '../../../domain/authorization/AuthorizationScope';
import { isValidPermissionId } from '../../../domain/authorization/PermissionSelector';
import type { ScopedRole, ScopedRoleAssignment } from '../../../domain/authorization/ScopedRbac';
import { parseCustomerId, parseTenantId } from '../../../domain/identifiers';
import { createTenantKey } from '../../../domain/organization';
import type {
    CreateRoleInput,
    CustomerRoleListQuery,
    CustomerRoleSummary,
    RoleAssignmentSummary,
    RoleDetailRecord,
    RolePermissionRule,
    RoleRepositoryPort,
    ScopedRoleFacts,
} from '../../../application/ports/RoleRepositoryPort';

type RoleRow = {
    readonly role_id: string;
    readonly scope_kind: 'platform' | 'customer' | 'tenant';
    readonly customer_id: string | null;
    readonly tenant_id: string | null;
};

type RolePermissionRow = {
    readonly role_id: string;
    readonly permission_id: string;
    readonly effect: 'allow' | 'deny';
};

type AssignmentRow = {
    readonly principal_id: string;
    readonly role_id: string;
};

/** Canonical concrete-scope key stored beside every role and assignment (see migration 020). */
export const authorizationScopeKey = (scope: AuthorizationScope): string => {
    switch (scope.kind) {
        case 'platform':
            return 'platform';
        case 'customer':
            return `customer:${scope.customerId}`;
        case 'tenant':
            return `tenant:${scope.tenantKey.customerId}:${scope.tenantKey.tenantId}`;
    }
};

/** Explicit SQLite mapping for scoped roles; instances are created per UoW transaction. */
export class SqliteRoleRepository implements RoleRepositoryPort {
    constructor(private readonly connection: Database.Database) {}

    findRole(roleId: string): ScopedRole | undefined {
        const row = this.connection
            .prepare('SELECT role_id, scope_kind, customer_id, tenant_id FROM roles WHERE role_id = ?')
            .get(roleId) as RoleRow | undefined;

        return row === undefined ? undefined : this.hydrateRoles([row])[0];
    }

    createRole(input: CreateRoleInput): void {
        assertTimestamp(input.createdAtMs);

        if (
            typeof input.roleId !== 'string' ||
            input.roleId.length === 0 ||
            typeof input.name !== 'string' ||
            input.name.trim() !== input.name ||
            input.name.length === 0 ||
            input.name.length > 100
        ) {
            throw new TypeError('Role is invalid.');
        }

        const allowed = validatedPermissionIds(input.permissionIds);
        const denied = validatedPermissionIds(input.deniedPermissionIds);

        if (allowed.some(permissionId => denied.includes(permissionId))) {
            throw new TypeError('A role cannot both allow and deny the same permission.');
        }

        const scope = input.scope;
        const customerId = scope.kind === 'platform' ? null : scope.kind === 'customer' ? scope.customerId : scope.tenantKey.customerId;
        const tenantId = scope.kind === 'tenant' ? scope.tenantKey.tenantId : null;

        this.connection
            .prepare(
                `INSERT INTO roles (role_id, name, scope_kind, customer_id, tenant_id, scope_key, created_at_ms, updated_at_ms)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
            )
            .run(
                input.roleId,
                input.name,
                scope.kind,
                customerId,
                tenantId,
                authorizationScopeKey(scope),
                input.createdAtMs,
                input.createdAtMs
            );

        const insertPermission = this.connection.prepare(
            'INSERT INTO role_permissions (role_id, permission_id, effect) VALUES (?, ?, ?)'
        );

        for (const permissionId of allowed) {
            insertPermission.run(input.roleId, permissionId, 'allow');
        }

        for (const permissionId of denied) {
            insertPermission.run(input.roleId, permissionId, 'deny');
        }
    }

    assignRoleToUser(input: Parameters<RoleRepositoryPort['assignRoleToUser']>[0]): void {
        assertTimestamp(input.createdAtMs);
        this.connection
            .prepare('INSERT INTO user_role_assignments (user_id, role_id, scope_key, created_at_ms) VALUES (?, ?, ?, ?)')
            .run(input.userId, input.roleId, authorizationScopeKey(input.scope), input.createdAtMs);
    }

    assignRoleToServicePrincipal(input: Parameters<RoleRepositoryPort['assignRoleToServicePrincipal']>[0]): void {
        assertTimestamp(input.createdAtMs);
        this.connection
            .prepare(
                `INSERT INTO service_principal_role_assignments
                     (service_principal_id, customer_id, role_id, scope_key, created_at_ms)
                 VALUES (?, ?, ?, ?, ?)`
            )
            .run(
                input.servicePrincipalId,
                input.customerId,
                input.roleId,
                authorizationScopeKey(input.scope),
                input.createdAtMs
            );
    }

    findRoleIdByScopeAndName(scope: AuthorizationScope, name: string): string | undefined {
        const row = this.connection
            .prepare('SELECT role_id FROM roles WHERE scope_key = ? AND name = ?')
            .get(authorizationScopeKey(scope), name) as { role_id: string } | undefined;

        return row?.role_id;
    }

    isRoleEmpty(roleId: string): boolean {
        const referenced = this.connection
            .prepare(
                `SELECT 1 AS referenced WHERE EXISTS (SELECT 1 FROM role_permissions WHERE role_id = @roleId)
                    OR EXISTS (SELECT 1 FROM user_role_assignments WHERE role_id = @roleId)
                    OR EXISTS (SELECT 1 FROM service_principal_role_assignments WHERE role_id = @roleId)`
            )
            .get({ roleId });

        return referenced === undefined;
    }

    deleteRole(input: Readonly<{ roleId: string }>): boolean {
        return this.connection.prepare('DELETE FROM roles WHERE role_id = ?').run(input.roleId).changes === 1;
    }

    findRolePermissionEffect(roleId: string, permissionId: string): 'allow' | 'deny' | undefined {
        const row = this.connection
            .prepare('SELECT effect FROM role_permissions WHERE role_id = ? AND permission_id = ?')
            .get(roleId, permissionId) as { effect: 'allow' | 'deny' } | undefined;

        return row?.effect;
    }

    addRolePermission(input: Parameters<RoleRepositoryPort['addRolePermission']>[0]): void {
        assertTimestamp(input.updatedAtMs);

        if (!isValidPermissionId(input.permissionId) || (input.effect !== 'allow' && input.effect !== 'deny')) {
            throw new TypeError('Role permission is invalid.');
        }

        this.connection
            .prepare('INSERT INTO role_permissions (role_id, permission_id, effect) VALUES (?, ?, ?)')
            .run(input.roleId, input.permissionId, input.effect);
        this.touchRole(input.roleId, input.updatedAtMs);
    }

    removeRolePermission(input: Parameters<RoleRepositoryPort['removeRolePermission']>[0]): boolean {
        assertTimestamp(input.updatedAtMs);

        const removed =
            this.connection
                .prepare('DELETE FROM role_permissions WHERE role_id = ? AND permission_id = ? AND effect = ?')
                .run(input.roleId, input.permissionId, input.effect).changes === 1;

        if (removed) {
            this.touchRole(input.roleId, input.updatedAtMs);
        }

        return removed;
    }

    hasUserRoleAssignment(userId: string, roleId: string): boolean {
        return (
            this.connection
                .prepare('SELECT 1 FROM user_role_assignments WHERE user_id = ? AND role_id = ?')
                .get(userId, roleId) !== undefined
        );
    }

    hasServicePrincipalRoleAssignment(servicePrincipalId: string, roleId: string): boolean {
        return (
            this.connection
                .prepare('SELECT 1 FROM service_principal_role_assignments WHERE service_principal_id = ? AND role_id = ?')
                .get(servicePrincipalId, roleId) !== undefined
        );
    }

    countActiveUserRoleHolders(query: Readonly<{ roleId: string; customerId: string; excludingUserId: string }>): number {
        if (
            typeof query?.roleId !== 'string' ||
            typeof query.customerId !== 'string' ||
            typeof query.excludingUserId !== 'string'
        ) {
            throw new TypeError('Active role holder query is invalid.');
        }

        return (
            this.connection
                .prepare(
                    `SELECT count(*) AS count
                       FROM user_role_assignments a
                       JOIN users u ON u.user_id = a.user_id AND u.status = 'active'
                       JOIN customer_memberships m ON m.user_id = a.user_id AND m.customer_id = ? AND m.status = 'active'
                      WHERE a.role_id = ? AND a.user_id <> ?`
                )
                .get(query.customerId, query.roleId, query.excludingUserId) as { count: number }
        ).count;
    }

    removeUserRoleAssignment(userId: string, roleId: string): boolean {
        return (
            this.connection
                .prepare('DELETE FROM user_role_assignments WHERE user_id = ? AND role_id = ?')
                .run(userId, roleId).changes === 1
        );
    }

    removeServicePrincipalRoleAssignment(servicePrincipalId: string, roleId: string): boolean {
        return (
            this.connection
                .prepare('DELETE FROM service_principal_role_assignments WHERE service_principal_id = ? AND role_id = ?')
                .run(servicePrincipalId, roleId).changes === 1
        );
    }

    loadUserRoleFacts(userId: string, scope: AuthorizationScope): ScopedRoleFacts {
        const rows = this.connection
            .prepare(
                'SELECT user_id AS principal_id, role_id FROM user_role_assignments WHERE user_id = ? AND scope_key = ? ORDER BY role_id'
            )
            .all(userId, authorizationScopeKey(scope)) as AssignmentRow[];

        return this.buildFacts(rows, scope);
    }

    loadServicePrincipalRoleFacts(servicePrincipalId: string, scope: AuthorizationScope): ScopedRoleFacts {
        const rows = this.connection
            .prepare(
                `SELECT service_principal_id AS principal_id, role_id FROM service_principal_role_assignments
                 WHERE service_principal_id = ? AND scope_key = ? ORDER BY role_id`
            )
            .all(servicePrincipalId, authorizationScopeKey(scope)) as AssignmentRow[];

        return this.buildFacts(rows, scope);
    }

    findRoleReferencedPermissionIds(permissionIds: readonly string[]): readonly string[] {
        if (!Array.isArray(permissionIds)) {
            throw new TypeError('Permission reference lookup is invalid.');
        }

        const findReference = this.connection.prepare('SELECT 1 FROM role_permissions WHERE permission_id = ? LIMIT 1');
        const referenced: string[] = [];

        for (const permissionId of new Set(permissionIds)) {
            if (findReference.get(permissionId) !== undefined) {
                referenced.push(permissionId);
            }
        }

        return Object.freeze(referenced.sort());
    }

    findRoleDetail(roleId: string): RoleDetailRecord | undefined {
        const row = this.connection
            .prepare(
                `SELECT r.role_id, r.name, r.scope_kind, r.customer_id, r.tenant_id, r.created_at_ms, r.updated_at_ms,
                        coalesce(sum(p.effect = 'allow'), 0) AS allow_count,
                        coalesce(sum(p.effect = 'deny'), 0) AS deny_count
                   FROM roles r
                   LEFT JOIN role_permissions p ON p.role_id = r.role_id
                  WHERE r.role_id = ?
                  GROUP BY r.role_id`
            )
            .get(roleId) as
            | (RoleRow & {
                  readonly name: string;
                  readonly created_at_ms: number;
                  readonly updated_at_ms: number;
                  readonly allow_count: number;
                  readonly deny_count: number;
              })
            | undefined;

        if (row === undefined) {
            return undefined;
        }

        return Object.freeze({
            roleId: row.role_id,
            name: row.name,
            scope: scopeFromRow(row),
            allowCount: row.allow_count,
            denyCount: row.deny_count,
            createdAtMs: row.created_at_ms,
            updatedAtMs: row.updated_at_ms,
        });
    }

    listRolePermissions(
        query: Readonly<{ roleId: string; offset: number; limit: number }>
    ): Readonly<{ items: readonly RolePermissionRule[]; totalItems: number }> {
        if (
            typeof query?.roleId !== 'string' ||
            !Number.isSafeInteger(query.offset) ||
            query.offset < 0 ||
            !Number.isSafeInteger(query.limit) ||
            query.limit < 1
        ) {
            throw new TypeError('Role permission list query is invalid.');
        }

        const total = this.connection
            .prepare('SELECT count(*) AS total_items FROM role_permissions WHERE role_id = ?')
            .get(query.roleId) as { readonly total_items: number };
        const rows = this.connection
            .prepare('SELECT permission_id, effect FROM role_permissions WHERE role_id = ? ORDER BY permission_id LIMIT ? OFFSET ?')
            .all(query.roleId, query.limit, query.offset) as ReadonlyArray<{
            readonly permission_id: string;
            readonly effect: 'allow' | 'deny';
        }>;

        return Object.freeze({
            items: Object.freeze(rows.map(row => Object.freeze({ permissionId: row.permission_id, effect: row.effect }))),
            totalItems: total.total_items,
        });
    }

    listRoleAssignments(
        query: Readonly<{ roleId: string; customerId: string; offset: number; limit: number }>
    ): Readonly<{ items: readonly RoleAssignmentSummary[]; totalItems: number }> {
        if (
            typeof query?.roleId !== 'string' ||
            typeof query.customerId !== 'string' ||
            !Number.isSafeInteger(query.offset) ||
            query.offset < 0 ||
            !Number.isSafeInteger(query.limit) ||
            query.limit < 1
        ) {
            throw new TypeError('Role assignment list query is invalid.');
        }

        // The label is the owning customer's own label for that member; a User of another customer never matches.
        const assignments = `SELECT 'user' AS principal_kind, a.user_id AS principal_id, m.display_label AS label, a.created_at_ms
                               FROM user_role_assignments a
                               LEFT JOIN customer_memberships m ON m.user_id = a.user_id AND m.customer_id = ?
                              WHERE a.role_id = ?
                             UNION ALL
                             SELECT 'machine-principal', service_principal_id, NULL, created_at_ms
                               FROM service_principal_role_assignments WHERE role_id = ?`;
        const total = this.connection
            .prepare(`SELECT count(*) AS total_items FROM (${assignments})`)
            .get(query.customerId, query.roleId, query.roleId) as { readonly total_items: number };
        const rows = this.connection
            .prepare(`${assignments} ORDER BY principal_kind, principal_id LIMIT ? OFFSET ?`)
            .all(query.customerId, query.roleId, query.roleId, query.limit, query.offset) as ReadonlyArray<{
            readonly principal_kind: 'user' | 'machine-principal';
            readonly principal_id: string;
            readonly label: string | null;
            readonly created_at_ms: number;
        }>;

        return Object.freeze({
            items: Object.freeze(
                rows.map(row =>
                    Object.freeze({
                        principalKind: row.principal_kind,
                        principalId: row.principal_id,
                        ...(row.label === null ? {} : { label: row.label }),
                        createdAtMs: row.created_at_ms,
                    })
                )
            ),
            totalItems: total.total_items,
        });
    }

    listCustomerRoles(query: CustomerRoleListQuery): Readonly<{ items: readonly CustomerRoleSummary[]; totalItems: number }> {
        if (
            typeof query?.customerId !== 'string' ||
            !Number.isSafeInteger(query.offset) ||
            query.offset < 0 ||
            !Number.isSafeInteger(query.limit) ||
            query.limit < 1
        ) {
            throw new TypeError('Customer role list query is invalid.');
        }

        const scopeKey = authorizationScopeKey({ kind: 'customer', customerId: parseCustomerId(query.customerId) });
        // The scope filter runs before both the count and the page, so a total never reveals other customers' roles.
        const total = this.connection
            .prepare('SELECT count(*) AS total_items FROM roles WHERE scope_key = ?')
            .get(scopeKey) as { readonly total_items: number };
        const rows = this.connection
            .prepare(
                `SELECT r.role_id, r.name,
                        coalesce(sum(p.effect = 'allow'), 0) AS allow_count,
                        coalesce(sum(p.effect = 'deny'), 0) AS deny_count
                   FROM roles r
                   LEFT JOIN role_permissions p ON p.role_id = r.role_id
                  WHERE r.scope_key = ?
                  GROUP BY r.role_id, r.name
                  ORDER BY r.name, r.role_id
                  LIMIT ? OFFSET ?`
            )
            .all(scopeKey, query.limit, query.offset) as ReadonlyArray<{
            readonly role_id: string;
            readonly name: string;
            readonly allow_count: number;
            readonly deny_count: number;
        }>;

        return Object.freeze({
            items: Object.freeze(
                rows.map(row =>
                    Object.freeze({
                        roleId: row.role_id,
                        name: row.name,
                        allowCount: row.allow_count,
                        denyCount: row.deny_count,
                    })
                )
            ),
            totalItems: total.total_items,
        });
    }

    private touchRole(roleId: string, updatedAtMs: number): void {
        // updated_at_ms must never precede created_at_ms (table CHECK), so a skewed clock cannot move it backwards.
        this.connection
            .prepare('UPDATE roles SET updated_at_ms = max(updated_at_ms, ?) WHERE role_id = ?')
            .run(updatedAtMs, roleId);
    }

    private buildFacts(rows: readonly AssignmentRow[], scope: AuthorizationScope): ScopedRoleFacts {
        if (rows.length === 0) {
            return Object.freeze({ roles: Object.freeze([]), assignments: Object.freeze([]) });
        }

        const roleIds = [...new Set(rows.map(row => row.role_id))];
        const roleRows = this.connection
            .prepare(
                `SELECT role_id, scope_kind, customer_id, tenant_id FROM roles
                 WHERE role_id IN (${roleIds.map(() => '?').join(', ')}) ORDER BY role_id`
            )
            .all(...roleIds) as RoleRow[];
        const assignments: ScopedRoleAssignment<string>[] = rows.map(row =>
            Object.freeze({ principalId: row.principal_id, roleId: row.role_id, scope })
        );

        return Object.freeze({ roles: this.hydrateRoles(roleRows), assignments: Object.freeze(assignments) });
    }

    private hydrateRoles(rows: readonly RoleRow[]): readonly ScopedRole[] {
        const permissionStatement = this.connection.prepare(
            'SELECT role_id, permission_id, effect FROM role_permissions WHERE role_id = ? ORDER BY permission_id'
        );

        return Object.freeze(
            rows.map(row => {
                const permissions = permissionStatement.all(row.role_id) as RolePermissionRow[];

                return Object.freeze({
                    id: row.role_id,
                    scope: scopeFromRow(row),
                    permissionIds: Object.freeze(permissions.filter(p => p.effect === 'allow').map(p => p.permission_id)),
                    deniedPermissionIds: Object.freeze(
                        permissions.filter(p => p.effect === 'deny').map(p => p.permission_id)
                    ),
                });
            })
        );
    }
}

const scopeFromRow = (row: RoleRow): AuthorizationScope => {
    switch (row.scope_kind) {
        case 'platform':
            return Object.freeze({ kind: 'platform' });
        case 'customer':
            return Object.freeze({ kind: 'customer', customerId: parseCustomerId(row.customer_id ?? '') });
        case 'tenant':
            return Object.freeze({
                kind: 'tenant',
                tenantKey: createTenantKey(parseCustomerId(row.customer_id ?? ''), parseTenantId(row.tenant_id ?? '')),
            });
    }
};

const validatedPermissionIds = (permissionIds: readonly string[]): readonly string[] => {
    if (!Array.isArray(permissionIds) || !permissionIds.every(isValidPermissionId)) {
        throw new TypeError('Role permission identifiers are invalid.');
    }

    if (new Set(permissionIds).size !== permissionIds.length) {
        throw new TypeError('Role permission identifiers must be unique.');
    }

    return permissionIds;
};

const assertTimestamp = (value: number): void => {
    if (!Number.isSafeInteger(value) || value < 0) {
        throw new TypeError('Role timestamp is invalid.');
    }
};
