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

import type { CustomerId } from '../identifiers';
import { sameTenantKey, type TenantKey } from '../organization';

export interface PlatformAuthorizationScope {
    readonly kind: 'platform';
}

export interface CustomerAuthorizationScope {
    readonly kind: 'customer';
    readonly customerId: CustomerId;
}

export interface TenantAuthorizationScope {
    readonly kind: 'tenant';
    readonly tenantKey: TenantKey;
}

/** An explicit authorization target; no implicit/global customer context exists. */
export type AuthorizationScope =
    | PlatformAuthorizationScope
    | CustomerAuthorizationScope
    | TenantAuthorizationScope;

/** Scope levels a permission definition can explicitly allow. */
export type PermissionScopeLevel = AuthorizationScope['kind'];

/** Compares concrete scope ownership; equal tenant slugs under different customers never match. */
export const sameAuthorizationScope = (left: AuthorizationScope, right: AuthorizationScope): boolean => {
    if (left.kind !== right.kind) {
        return false;
    }

    switch (left.kind) {
        case 'platform':
            return true;
        case 'customer':
            return right.kind === 'customer' && left.customerId === right.customerId;
        case 'tenant':
            return right.kind === 'tenant' && sameTenantKey(left.tenantKey, right.tenantKey);
    }
};

/** Permission definitions opt into scope levels; unknown/unsupported levels deny by absence. */
export const permissionAllowsScope = (
    allowedScopes: readonly PermissionScopeLevel[],
    scope: AuthorizationScope
): boolean => allowedScopes.includes(scope.kind);

/** Role ownership and assignment scope must be the same concrete scope. */
export const roleCanBeAssignedAtScope = (
    roleOwnerScope: AuthorizationScope,
    assignmentScope: AuthorizationScope
): boolean => sameAuthorizationScope(roleOwnerScope, assignmentScope);
