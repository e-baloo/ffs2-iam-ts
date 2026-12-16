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

import { isValidMachineResourceIdentifier } from './MachineTokenAudience';
import { isValidPermissionId } from './PermissionSelector';
import { SlugSchema } from '../../types/Slug';

/** IAM-owned permissions are never imported from a business-BC manifest. */
export const RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE = 'bc-iam';

export type PermissionCatalogManifest = Readonly<{
    catalogNamespace: string;
    catalogVersion: number;
    resourceIdentifier: string;
    permissionIds: readonly string[];
}>;

export type PermissionCatalogManifestParseResult =
    | Readonly<{ status: 'accepted'; manifest: PermissionCatalogManifest; canonicalJson: string }>
    | Readonly<{
          status: 'rejected';
          reason: 'invalid-manifest' | 'invalid-namespace' | 'invalid-version' | 'invalid-resource' | 'invalid-permissions';
      }>;

const INVALID_MANIFEST: PermissionCatalogManifestParseResult = Object.freeze({
    status: 'rejected',
    reason: 'invalid-manifest',
});

const INVALID_NAMESPACE: PermissionCatalogManifestParseResult = Object.freeze({
    status: 'rejected',
    reason: 'invalid-namespace',
});

const INVALID_VERSION: PermissionCatalogManifestParseResult = Object.freeze({
    status: 'rejected',
    reason: 'invalid-version',
});

const INVALID_RESOURCE: PermissionCatalogManifestParseResult = Object.freeze({
    status: 'rejected',
    reason: 'invalid-resource',
});

const INVALID_PERMISSIONS: PermissionCatalogManifestParseResult = Object.freeze({
    status: 'rejected',
    reason: 'invalid-permissions',
});

/**
 * Validates the internal versioned catalog shape and emits a stable JSON form.
 * Permission order is not semantic, so canonical output sorts IDs lexically.
 */
export const parsePermissionCatalogManifest = (value: unknown): PermissionCatalogManifestParseResult => {
    if (!isRecord(value) || !hasExactKeys(value, ['catalogNamespace', 'catalogVersion', 'resourceIdentifier', 'permissionIds'])) {
        return INVALID_MANIFEST;
    }

    if (
        typeof value.catalogNamespace !== 'string' ||
        !SlugSchema.safeParse(value.catalogNamespace).success ||
        value.catalogNamespace === RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE
    ) {
        return INVALID_NAMESPACE;
    }

    if (!Number.isSafeInteger(value.catalogVersion) || (value.catalogVersion as number) < 1) {
        return INVALID_VERSION;
    }

    if (!isValidMachineResourceIdentifier(value.resourceIdentifier)) {
        return INVALID_RESOURCE;
    }

    if (!Array.isArray(value.permissionIds)) {
        return INVALID_PERMISSIONS;
    }

    const permissionIds: string[] = [];
    const seen = new Set<string>();

    for (const candidate of value.permissionIds) {
        if (
            !isValidPermissionId(candidate) ||
            !belongsToNamespace(candidate, value.catalogNamespace) ||
            seen.has(candidate)
        ) {
            return INVALID_PERMISSIONS;
        }

        seen.add(candidate);
        permissionIds.push(candidate);
    }

    permissionIds.sort();

    const manifest: PermissionCatalogManifest = Object.freeze({
        catalogNamespace: value.catalogNamespace,
        catalogVersion: value.catalogVersion as number,
        resourceIdentifier: value.resourceIdentifier,
        permissionIds: Object.freeze(permissionIds),
    });
    const canonicalJson = JSON.stringify({
        catalogNamespace: manifest.catalogNamespace,
        catalogVersion: manifest.catalogVersion,
        resourceIdentifier: manifest.resourceIdentifier,
        permissionIds: manifest.permissionIds,
    });

    return Object.freeze({ status: 'accepted', manifest, canonicalJson });
};

const belongsToNamespace = (permissionId: string, namespace: string): boolean =>
    permissionId.startsWith(`${namespace}:`) || permissionId.startsWith(`${namespace}.`);

const isRecord = (value: unknown): value is Record<string, unknown> =>
    typeof value === 'object' && value !== null && !Array.isArray(value);

const hasExactKeys = (value: object, requiredKeys: readonly string[]): boolean => {
    const keys = Object.keys(value);
    return keys.length === requiredKeys.length && requiredKeys.every(key => Object.hasOwn(value, key));
};
