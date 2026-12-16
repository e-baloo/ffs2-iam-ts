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
    loadUserRoleFacts(userId: string, scope: AuthorizationScope): ScopedRoleFacts;
    loadServicePrincipalRoleFacts(servicePrincipalId: string, scope: AuthorizationScope): ScopedRoleFacts;
    /** Subset of `permissionIds` that any role still allows or denies; used to fence catalog imports. */
    findRoleReferencedPermissionIds(permissionIds: readonly string[]): readonly string[];
};
