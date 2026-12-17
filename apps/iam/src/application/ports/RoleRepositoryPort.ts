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

import type { AuthorizationScope } from '../../domain/authorization/AuthorizationScope';
import type { ScopedRole, ScopedRoleAssignment } from '../../domain/authorization/ScopedRbac';

/** Roles and assignments for one principal at one concrete scope, shaped for `evaluateScopedRolePermission`. */
export type ScopedRoleFacts = Readonly<{
    roles: readonly ScopedRole[];
    assignments: readonly ScopedRoleAssignment<string>[];
}>;

export type CreateRoleInput = Readonly<{
    roleId: string;
    name: string;
    scope: AuthorizationScope;
    /** Exact PermissionIds granted by the role. */
    permissionIds: readonly string[];
    /** Exact PermissionIds explicitly denied by the role. */
    deniedPermissionIds: readonly string[];
    createdAtMs: number;
}>;

/** A customer-scoped role as listed to administrators: identity, name and how many exact rules it holds. */
export type CustomerRoleSummary = Readonly<{
    roleId: string;
    name: string;
    allowCount: number;
    denyCount: number;
}>;

export type CustomerRoleListQuery = Readonly<{
    customerId: string;
    /** Zero-based offset and bounded limit, already validated by the application layer. */
    offset: number;
    limit: number;
}>;

/** A role with its owner scope and rule counts, for administrators. */
export type RoleDetailRecord = Readonly<{
    roleId: string;
    name: string;
    scope: AuthorizationScope;
    allowCount: number;
    denyCount: number;
    createdAtMs: number;
    updatedAtMs: number;
}>;

/** One exact rule of a role. */
export type RolePermissionRule = Readonly<{ permissionId: string; effect: 'allow' | 'deny' }>;

/** One principal holding a role. Only identifiers and the assignment time; no identity details. */
export type RoleAssignmentSummary = Readonly<{
    principalKind: 'user' | 'machine-principal';
    principalId: string;
    /** For a User: the owner customer's display label for that member, when set. Never for a machine principal. */
    label?: string;
    createdAtMs: number;
}>;

/**
 * Transaction-scoped persistence for scoped roles and explicit assignments. It stores and reads state only: it
 * does not authorize callers, check catalog approval or audit. Those belong to the future audited use cases.
 * Database constraints reject cross-scope assignments, so violations throw rather than being silently coerced.
 */
export type RoleRepositoryPort = {
    findRole(roleId: string): ScopedRole | undefined;
    /** Throws on duplicate role/name, unknown customer/tenant, a PermissionId both allowed and denied, or bad input. */
    createRole(input: CreateRoleInput): void;
    /** The role must be owned by exactly `scope`; the database rejects any other pairing. */
    assignRoleToUser(input: Readonly<{ userId: string; roleId: string; scope: AuthorizationScope; createdAtMs: number }>): void;
    /** Customer/tenant scopes of the principal's own customer only; platform and foreign-customer roles throw. */
    assignRoleToServicePrincipal(
        input: Readonly<{
            servicePrincipalId: string;
            customerId: string;
            roleId: string;
            scope: AuthorizationScope;
            createdAtMs: number;
        }>
    ): void;
    /** Role at one exact concrete scope with this exact name, if any (names are unique per owner scope). */
    findRoleIdByScopeAndName(scope: AuthorizationScope, name: string): string | undefined;
    /** True when the role holds no allow/deny entry and no user or service-principal assignment. */
    isRoleEmpty(roleId: string): boolean;
    /** Removes an empty role; returns false when it does not exist. Throws if anything still references it. */
    deleteRole(input: Readonly<{ roleId: string }>): boolean;
    /** Exact effect of one PermissionId on a role, if any. */
    findRolePermissionEffect(roleId: string, permissionId: string): 'allow' | 'deny' | undefined;
    /** Adds one exact entry; throws when the role already has any effect for that PermissionId. */
    addRolePermission(
        input: Readonly<{ roleId: string; permissionId: string; effect: 'allow' | 'deny'; updatedAtMs: number }>
    ): void;
    /** Removes one entry only when it has exactly `effect`; returns whether a row was removed. */
    removeRolePermission(
        input: Readonly<{ roleId: string; permissionId: string; effect: 'allow' | 'deny'; updatedAtMs: number }>
    ): boolean;
    hasUserRoleAssignment(userId: string, roleId: string): boolean;
    hasServicePrincipalRoleAssignment(servicePrincipalId: string, roleId: string): boolean;
    /**
     * Users holding the role who are active and active members of `customerId`, other than `excludingUserId`.
     * Used by the last-administrator rule, which must run in the same transaction as the removal.
     */
    countActiveUserRoleHolders(query: Readonly<{ roleId: string; customerId: string; excludingUserId: string }>): number;
    /** Returns whether an assignment row was removed. */
    removeUserRoleAssignment(userId: string, roleId: string): boolean;
    /** Returns whether an assignment row was removed. */
    removeServicePrincipalRoleAssignment(servicePrincipalId: string, roleId: string): boolean;
    loadUserRoleFacts(userId: string, scope: AuthorizationScope): ScopedRoleFacts;
    loadServicePrincipalRoleFacts(servicePrincipalId: string, scope: AuthorizationScope): ScopedRoleFacts;
    /** Subset of `permissionIds` that any role still allows or denies; used to fence catalog imports. */
    findRoleReferencedPermissionIds(permissionIds: readonly string[]): readonly string[];
    /** A role of any scope with its counts, or `undefined`; the caller decides whether it may be shown. */
    findRoleDetail(roleId: string): RoleDetailRecord | undefined;
    /** Exact allow/deny rules of the role ordered by PermissionId; offset/limit are already validated. */
    listRolePermissions(
        query: Readonly<{ roleId: string; offset: number; limit: number }>
    ): Readonly<{ items: readonly RolePermissionRule[]; totalItems: number }>;
    /** Users and machine principals holding the role, ordered by kind then id; offset/limit are already validated. */
    listRoleAssignments(
        query: Readonly<{ roleId: string; customerId: string; offset: number; limit: number }>
    ): Readonly<{ items: readonly RoleAssignmentSummary[]; totalItems: number }>;
    /** Roles owned by exactly this customer's customer scope (never tenant or platform roles), ordered by name then id. */
    listCustomerRoles(query: CustomerRoleListQuery): Readonly<{ items: readonly CustomerRoleSummary[]; totalItems: number }>;
};
