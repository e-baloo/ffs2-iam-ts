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

import { isValidPermissionId } from './PermissionSelector';

export const MAX_MACHINE_SCOPE_LENGTH = 16_384;

export type MachineTokenScopeParseResult =
    | Readonly<{ status: 'accepted'; permissionIds: readonly string[] }>
    | Readonly<{ status: 'rejected' }>;

const REJECTED: MachineTokenScopeParseResult = Object.freeze({ status: 'rejected' });

/** Parses the OAuth space-delimited scope value as a canonical, non-empty set of exact PermissionIds. */
export const parseMachineTokenScope = (value: unknown): MachineTokenScopeParseResult => {
    if (
        typeof value !== 'string' ||
        value.length === 0 ||
        value.length > MAX_MACHINE_SCOPE_LENGTH ||
        value !== value.trim()
    ) {
        return REJECTED;
    }

    const permissionIds = value.split(' ');
    const uniquePermissionIds = new Set<string>();

    for (const permissionId of permissionIds) {
        if (!isValidPermissionId(permissionId) || uniquePermissionIds.has(permissionId)) {
            return REJECTED;
        }

        uniquePermissionIds.add(permissionId);
    }

    return Object.freeze({ status: 'accepted', permissionIds: Object.freeze(permissionIds) });
};

/** Serializes already validated PermissionIds to the canonical OAuth scope representation. */
export const serializeMachineTokenScope = (permissionIds: readonly string[]): string | undefined => {
    if (
        !Array.isArray(permissionIds) ||
        permissionIds.length === 0 ||
        permissionIds.some(permissionId => !isValidPermissionId(permissionId)) ||
        new Set(permissionIds).size !== permissionIds.length
    ) {
        return undefined;
    }

    const scope = permissionIds.join(' ');
    return scope.length <= MAX_MACHINE_SCOPE_LENGTH ? scope : undefined;
};
