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

import {
    permissionAllowsScope,
    roleCanBeAssignedAtScope,
    sameAuthorizationScope,
    type AuthorizationScope,
    type PermissionScopeLevel,
} from './AuthorizationScope';
import { permissionSelectorMatches } from './PermissionSelector';

/** Declarative permission metadata; semantics remain owned by its business BC. */
export interface PermissionDefinition<TPermissionId extends string = string> {
    readonly id: TPermissionId;
    readonly allowedScopes: readonly PermissionScopeLevel[];
}

/** One non-inheriting permission set owned by a concrete scope. */
export interface ScopedRole<
    TRoleId extends string = string,
    TPermissionId extends string = string
> {
    readonly id: TRoleId;
    readonly scope: AuthorizationScope;
    /** Permission selectors granted by this role; wildcards apply only after the BC namespace. */
    readonly permissionIds: readonly TPermissionId[];
    /** Permission selectors explicitly denied by this role. */
    readonly deniedPermissionIds?: readonly TPermissionId[];
}

/** A principal's explicit assignment of a role at a concrete scope. */
export interface ScopedRoleAssignment<TPrincipalId, TRoleId extends string = string> {
    readonly principalId: TPrincipalId;
    readonly roleId: TRoleId;
    readonly scope: AuthorizationScope;
}

export type ScopedRbacDenialReason =
    | 'unknown-permission'
    | 'ambiguous-permission'
    | 'permission-scope-not-allowed'
    | 'no-role-assignment'
    | 'invalid-role-assignment'
    | 'permission-not-in-role'
    | 'explicit-deny';

export type ScopedRbacDecision =
    | Readonly<{ allowed: true }>
    | Readonly<{ allowed: false; reason: ScopedRbacDenialReason }>;

export interface ScopedRbacEvaluation<TPrincipalId, TRoleId extends string, TPermissionId extends string> {
    readonly principalId: TPrincipalId;
    readonly permissionId: TPermissionId;
    readonly scope: AuthorizationScope;
    readonly permissions: readonly PermissionDefinition<TPermissionId>[];
    readonly roles: readonly ScopedRole<TRoleId, TPermissionId>[];
    readonly assignments: readonly ScopedRoleAssignment<TPrincipalId, TRoleId>[];
}

/**
 * Evaluates only the explicit scoped-role portion of RBAC. It does not check
 * authentication, session state, memberships, organization lifecycle, or resource ownership.
 */
export const evaluateScopedRolePermission = <
    TPrincipalId,
    TRoleId extends string,
    TPermissionId extends string
>(input: ScopedRbacEvaluation<TPrincipalId, TRoleId, TPermissionId>): ScopedRbacDecision => {
    const definitions = input.permissions.filter(definition => definition.id === input.permissionId);

    if (definitions.length === 0) {
        return deny('unknown-permission');
    }

    if (definitions.length > 1) {
        return deny('ambiguous-permission');
    }

    const permission = definitions[0];

    if (permission === undefined || !permissionAllowsScope(permission.allowedScopes, input.scope)) {
        return deny('permission-scope-not-allowed');
    }

    const assignments = input.assignments.filter(
        assignment =>
            assignment.principalId === input.principalId &&
            sameAuthorizationScope(assignment.scope, input.scope)
    );

    if (assignments.length === 0) {
        return deny('no-role-assignment');
    }

    let permissionAssigned = false;
    let explicitlyDenied = false;

    for (const assignment of assignments) {
        const matchingRoles = input.roles.filter(role => role.id === assignment.roleId);

        if (matchingRoles.length !== 1) {
            return deny('invalid-role-assignment');
        }

        const role = matchingRoles[0];

        if (
            role === undefined ||
            !roleCanBeAssignedAtScope(role.scope, assignment.scope) ||
            !sameAuthorizationScope(role.scope, input.scope)
        ) {
            return deny('invalid-role-assignment');
        }

        permissionAssigned ||= role.permissionIds.some(selector =>
            permissionSelectorMatches(selector, input.permissionId)
        );
        explicitlyDenied ||= role.deniedPermissionIds?.some(selector =>
            permissionSelectorMatches(selector, input.permissionId)
        ) ?? false;
    }

    if (explicitlyDenied) {
        return deny('explicit-deny');
    }

    return permissionAssigned ? allow() : deny('permission-not-in-role');
};

const allow = (): ScopedRbacDecision => Object.freeze({ allowed: true });

const deny = (reason: ScopedRbacDenialReason): ScopedRbacDecision =>
    Object.freeze({ allowed: false, reason });
