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

const SHA256_HEX_PATTERN = /^[0-9a-f]{64}(?![\s\S])/;

export type PermissionCatalogRevision = Readonly<{
    catalogVersion: number;
    manifestSha256: string;
}>;

export type PermissionCatalogImportDecision =
    | Readonly<{ status: 'apply'; change: 'created' | 'advanced' }>
    | Readonly<{ status: 'unchanged' }>
    | Readonly<{ status: 'rejected'; reason: 'invalid-revision' | 'revision-stale' | 'revision-conflict' }>;

const INVALID_REVISION: PermissionCatalogImportDecision = Object.freeze({
    status: 'rejected',
    reason: 'invalid-revision',
});

/** Applies the approved monotonic-version and exact-retry rules before any write. */
export const decidePermissionCatalogImport = (
    current: PermissionCatalogRevision | undefined,
    proposed: PermissionCatalogRevision
): PermissionCatalogImportDecision => {
    if (!isValidRevision(proposed) || (current !== undefined && !isValidRevision(current))) {
        return INVALID_REVISION;
    }

    if (current === undefined) {
        return Object.freeze({ status: 'apply', change: 'created' });
    }

    if (proposed.catalogVersion < current.catalogVersion) {
        return Object.freeze({ status: 'rejected', reason: 'revision-stale' });
    }

    if (proposed.catalogVersion === current.catalogVersion) {
        return proposed.manifestSha256 === current.manifestSha256
            ? Object.freeze({ status: 'unchanged' })
            : Object.freeze({ status: 'rejected', reason: 'revision-conflict' });
    }

    return Object.freeze({ status: 'apply', change: 'advanced' });
};

const isValidRevision = (value: PermissionCatalogRevision): boolean =>
    value !== null &&
    typeof value === 'object' &&
    Number.isSafeInteger(value.catalogVersion) &&
    value.catalogVersion >= 1 &&
    typeof value.manifestSha256 === 'string' &&
    SHA256_HEX_PATTERN.test(value.manifestSha256);
