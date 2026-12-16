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
import { RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE } from './PermissionCatalogManifest';
import { SlugSchema } from '../../types/Slug';

export type PermissionCatalogScopeApprovalReplacementPlan = Readonly<{
    status: 'accepted';
    change: 'replace' | 'unchanged';
    permissionIds: readonly string[];
    addedPermissionIds: readonly string[];
    removedPermissionIds: readonly string[];
}>;

export type PermissionCatalogScopeApprovalReplacementResult =
    | PermissionCatalogScopeApprovalReplacementPlan
    | Readonly<{
          status: 'rejected';
          reason:
              | 'invalid-command'
              | 'invalid-namespace'
              | 'invalid-catalog'
              | 'invalid-current-approvals'
              | 'invalid-request'
              | 'permission-not-in-catalog';
      }>;

const INVALID_COMMAND: PermissionCatalogScopeApprovalReplacementResult = Object.freeze({
    status: 'rejected',
    reason: 'invalid-command',
});

const INVALID_NAMESPACE: PermissionCatalogScopeApprovalReplacementResult = Object.freeze({
    status: 'rejected',
    reason: 'invalid-namespace',
});

const INVALID_CATALOG: PermissionCatalogScopeApprovalReplacementResult = Object.freeze({
    status: 'rejected',
    reason: 'invalid-catalog',
});

const INVALID_CURRENT_APPROVALS: PermissionCatalogScopeApprovalReplacementResult = Object.freeze({
    status: 'rejected',
    reason: 'invalid-current-approvals',
});

const INVALID_REQUEST: PermissionCatalogScopeApprovalReplacementResult = Object.freeze({
    status: 'rejected',
    reason: 'invalid-request',
});

const PERMISSION_NOT_IN_CATALOG: PermissionCatalogScopeApprovalReplacementResult = Object.freeze({
    status: 'rejected',
    reason: 'permission-not-in-catalog',
});

/**
 * Validates a complete customer scope-approval replacement against one imported
 * catalog snapshot. This is planning only: it neither authorizes nor persists.
 */
export const planPermissionCatalogScopeApprovalReplacement = (
    value: unknown
): PermissionCatalogScopeApprovalReplacementResult => {
    if (
        !isRecord(value) ||
        !hasExactKeys(value, [
            'catalogNamespace',
            'catalogPermissionIds',
            'currentApprovedPermissionIds',
            'requestedPermissionIds',
        ]) ||
        typeof value.catalogNamespace !== 'string' ||
        !Array.isArray(value.catalogPermissionIds) ||
        !Array.isArray(value.currentApprovedPermissionIds) ||
        !Array.isArray(value.requestedPermissionIds)
    ) {
        return INVALID_COMMAND;
    }

    const namespace = value.catalogNamespace;

    if (
        !SlugSchema.safeParse(namespace).success ||
        namespace === RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE
    ) {
        return INVALID_NAMESPACE;
    }

    const catalogPermissionIds = toUniqueSortedPermissionSet(value.catalogPermissionIds, namespace);

    if (catalogPermissionIds === undefined) {
        return INVALID_CATALOG;
    }

    const catalogPermissionSet = new Set(catalogPermissionIds);
    const currentApprovedPermissionIds = toUniqueSortedPermissionSet(
        value.currentApprovedPermissionIds,
        namespace
    );

    if (
        currentApprovedPermissionIds === undefined ||
        currentApprovedPermissionIds.some(permissionId => !catalogPermissionSet.has(permissionId))
    ) {
        return INVALID_CURRENT_APPROVALS;
    }

    const requestedPermissionIds = toUniqueSortedPermissionSet(value.requestedPermissionIds, namespace);

    if (requestedPermissionIds === undefined) {
        return INVALID_REQUEST;
    }

    if (requestedPermissionIds.some(permissionId => !catalogPermissionSet.has(permissionId))) {
        return PERMISSION_NOT_IN_CATALOG;
    }

    const currentSet = new Set(currentApprovedPermissionIds);
    const requestedSet = new Set(requestedPermissionIds);
    const addedPermissionIds = requestedPermissionIds.filter(permissionId => !currentSet.has(permissionId));
    const removedPermissionIds = currentApprovedPermissionIds.filter(permissionId => !requestedSet.has(permissionId));

    return Object.freeze({
        status: 'accepted',
        change: addedPermissionIds.length === 0 && removedPermissionIds.length === 0 ? 'unchanged' : 'replace',
        permissionIds: Object.freeze(requestedPermissionIds),
        addedPermissionIds: Object.freeze(addedPermissionIds),
        removedPermissionIds: Object.freeze(removedPermissionIds),
    });
};

const toUniqueSortedPermissionSet = (value: readonly unknown[], namespace: string): string[] | undefined => {
    const permissionIds: string[] = [];
    const seen = new Set<string>();

    for (const candidate of value) {
        if (
            !isValidPermissionId(candidate) ||
            !belongsToNamespace(candidate, namespace) ||
            seen.has(candidate)
        ) {
            return undefined;
        }

        seen.add(candidate);
        permissionIds.push(candidate);
    }

    return permissionIds.sort();
};

const belongsToNamespace = (permissionId: string, namespace: string): boolean =>
    permissionId.startsWith(`${namespace}:`) || permissionId.startsWith(`${namespace}.`);

const isRecord = (value: unknown): value is Record<string, unknown> =>
    typeof value === 'object' && value !== null && !Array.isArray(value);

const hasExactKeys = (value: object, requiredKeys: readonly string[]): boolean => {
    const keys = Object.keys(value);
    return keys.length === requiredKeys.length && requiredKeys.every(key => Object.hasOwn(value, key));
};
