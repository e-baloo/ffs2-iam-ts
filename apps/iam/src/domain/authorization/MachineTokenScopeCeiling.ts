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

import { permissionSelectorMatches } from './PermissionSelector';

export interface MachineTokenScopeCeilingInput {
    readonly requestedPermissionIds: readonly string[];
    /** Must be the approved catalog IDs for exactly one receiving BC. */
    readonly approvedPermissionIdsForReceivingBc: readonly string[];
}

export type MachineTokenScopeCeilingResult =
    | Readonly<{ status: 'accepted'; permissionIds: readonly string[] }>
    | Readonly<{
          status: 'rejected';
          reason: 'invalid-requested-permission' | 'invalid-approved-catalog' | 'permission-not-approved';
      }>;

const INVALID_REQUESTED_PERMISSION: MachineTokenScopeCeilingResult = Object.freeze({
    status: 'rejected',
    reason: 'invalid-requested-permission',
});

const INVALID_APPROVED_CATALOG: MachineTokenScopeCeilingResult = Object.freeze({
    status: 'rejected',
    reason: 'invalid-approved-catalog',
});

const PERMISSION_NOT_APPROVED: MachineTokenScopeCeilingResult = Object.freeze({
    status: 'rejected',
    reason: 'permission-not-approved',
});

/**
 * Validates requested exact PermissionIds against one trusted receiving-BC catalog.
 * This only constructs a scope ceiling; it does not grant authorization or authenticate a caller/token.
 */
export const resolveMachineTokenScopeCeiling = (
    input: MachineTokenScopeCeilingInput
): MachineTokenScopeCeilingResult => {
    if (!Array.isArray(input?.requestedPermissionIds)) {
        return INVALID_REQUESTED_PERMISSION;
    }

    if (!Array.isArray(input.approvedPermissionIdsForReceivingBc)) {
        return INVALID_APPROVED_CATALOG;
    }

    const approvedPermissionIds = new Set<string>();

    for (const permissionId of input.approvedPermissionIdsForReceivingBc) {
        if (typeof permissionId !== 'string' || !permissionSelectorMatches(permissionId, permissionId)) {
            return INVALID_APPROVED_CATALOG;
        }

        if (approvedPermissionIds.has(permissionId)) {
            return INVALID_APPROVED_CATALOG;
        }

        approvedPermissionIds.add(permissionId);
    }

    for (const permissionId of input.requestedPermissionIds) {
        if (typeof permissionId !== 'string' || !permissionSelectorMatches(permissionId, permissionId)) {
            return INVALID_REQUESTED_PERMISSION;
        }

        if (!approvedPermissionIds.has(permissionId)) {
            return PERMISSION_NOT_APPROVED;
        }
    }

    return Object.freeze({
        status: 'accepted',
        permissionIds: Object.freeze([...input.requestedPermissionIds]),
    });
};
