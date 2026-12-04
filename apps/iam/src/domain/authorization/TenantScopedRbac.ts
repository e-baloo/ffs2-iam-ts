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
    isTenantMembershipAvailable,
    type CustomerMembership,
    type TenantMembership,
} from '../memberships';
import type { CustomerLifecycle, TenantLifecycle } from '../organization';
import { evaluateAllTenantTargets, type AllTenantTargetsDecision } from './AllTenantTargets';
import {
    evaluateScopedRolePermission,
    type ScopedRbacDenialReason,
    type ScopedRbacEvaluation,
} from './ScopedRbac';

export type TenantScopedRbacDenialReason = 'membership-unavailable' | ScopedRbacDenialReason;

/** Inputs for a single tenant-scoped RBAC decision, excluding session/authentication checks. */
export interface TenantScopedRbacEvaluation<
    TPrincipalId,
    TRoleId extends string,
    TPermissionId extends string
> extends Omit<ScopedRbacEvaluation<TPrincipalId, TRoleId, TPermissionId>, 'scope'> {
    readonly customerMembership: CustomerMembership<TPrincipalId>;
    readonly tenantMembership: TenantMembership<TPrincipalId>;
    readonly customer: CustomerLifecycle;
    readonly tenant: TenantLifecycle;
}

export type TenantScopedRbacResult =
    | Readonly<{ allowed: true }>
    | Readonly<{ allowed: false; reason: TenantScopedRbacDenialReason }>;

/** Requires current membership/lifecycle facts before evaluating the role grant at the exact tenant key. */
export const evaluateTenantScopedRbac = <
    TPrincipalId,
    TRoleId extends string,
    TPermissionId extends string
>(input: TenantScopedRbacEvaluation<TPrincipalId, TRoleId, TPermissionId>): TenantScopedRbacResult => {
    if (
        input.customerMembership.userId !== input.principalId ||
        !isTenantMembershipAvailable(
            input.customerMembership,
            input.tenantMembership,
            input.customer,
            input.tenant
        )
    ) {
        return Object.freeze({ allowed: false, reason: 'membership-unavailable' });
    }

    return evaluateScopedRolePermission({
        principalId: input.principalId,
        permissionId: input.permissionId,
        scope: { kind: 'tenant', tenantKey: input.tenant.key },
        permissions: input.permissions,
        roles: input.roles,
        assignments: input.assignments,
    });
};

export interface TenantScopedTarget<TPrincipalId> {
    readonly tenantMembership: TenantMembership<TPrincipalId>;
    readonly tenant: TenantLifecycle;
}

/** Inputs for all-or-nothing evaluation of tenant-scoped RBAC across one customer. */
export interface MultiTenantScopedRbacEvaluation<
    TPrincipalId,
    TRoleId extends string,
    TPermissionId extends string
> {
    readonly principalId: TPrincipalId;
    readonly permissionId: TPermissionId;
    readonly customerMembership: CustomerMembership<TPrincipalId>;
    readonly customer: CustomerLifecycle;
    readonly targets: readonly TenantScopedTarget<TPrincipalId>[];
    readonly permissions: ScopedRbacEvaluation<TPrincipalId, TRoleId, TPermissionId>['permissions'];
    readonly roles: ScopedRbacEvaluation<TPrincipalId, TRoleId, TPermissionId>['roles'];
    readonly assignments: ScopedRbacEvaluation<TPrincipalId, TRoleId, TPermissionId>['assignments'];
}

/**
 * Checks lifecycle, membership, and exact-scope RBAC for every target tenant.
 * Session, epoch, recent-proof, trusted resource mapping, and audit checks remain outside this domain helper.
 */
export const evaluateMultiTenantScopedRbac = <
    TPrincipalId,
    TRoleId extends string,
    TPermissionId extends string
>(input: MultiTenantScopedRbacEvaluation<TPrincipalId, TRoleId, TPermissionId>): AllTenantTargetsDecision =>
    evaluateAllTenantTargets(
        input.targets.map(target => target.tenant.key),
        (_targetKey, index) => {
            const target = input.targets[index];

            if (target === undefined) {
                return false;
            }

            return evaluateTenantScopedRbac({
                principalId: input.principalId,
                permissionId: input.permissionId,
                customerMembership: input.customerMembership,
                tenantMembership: target.tenantMembership,
                customer: input.customer,
                tenant: target.tenant,
                permissions: input.permissions,
                roles: input.roles,
                assignments: input.assignments,
            }).allowed;
        }
    );
