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

import type Database from 'better-sqlite3';
import type { CustomerId } from '../../../domain/identifiers';
import { isValidMachineResourceIdentifier } from '../../../domain/authorization/MachineTokenAudience';
import { isValidPermissionId } from '../../../domain/authorization/PermissionSelector';
import { SlugSchema } from '../../../types/Slug';
import type { MachineTokenScopePolicySnapshot } from '../../../application/ports/MachineTokenScopePolicyPort';
import type { MachineTokenScopePolicyRepositoryPort } from '../../../application/ports/MachineTokenScopePolicyRepositoryPort';
import type { PermissionCatalogRevision } from '../../../domain/authorization/PermissionCatalogImportDecision';

type PolicyRow = {
    readonly catalog_namespace: string;
    readonly resource_identifier: string;
    readonly permission_id: string | null;
};

type CatalogRevisionRow = {
    readonly catalog_version: number;
    readonly manifest_sha256: string;
};

/** Reads the current exact resource/catalog/customer-approval snapshot in the caller's transaction. */
export class SqliteMachineTokenScopePolicyRepository implements MachineTokenScopePolicyRepositoryPort {
    constructor(private readonly connection: Database.Database) {}

    findCatalogRevision(catalogNamespace: string): PermissionCatalogRevision | undefined {
        if (!SlugSchema.safeParse(catalogNamespace).success) {
            return undefined;
        }

        const row = this.connection.prepare(`
            SELECT catalog_version, manifest_sha256
            FROM permission_catalogs
            WHERE catalog_namespace = ?
        `).get(catalogNamespace) as CatalogRevisionRow | undefined;

        if (row === undefined) {
            return undefined;
        }

        if (
            !Number.isSafeInteger(row.catalog_version) ||
            row.catalog_version < 1 ||
            !/^[0-9a-f]{64}(?![\s\S])/.test(row.manifest_sha256)
        ) {
            throw new TypeError('Permission catalog revision is invalid.');
        }

        return Object.freeze({ catalogVersion: row.catalog_version, manifestSha256: row.manifest_sha256 });
    }

    resolveApprovedPermissionIds(
        customerId: CustomerId,
        requestedResource: string
    ): MachineTokenScopePolicySnapshot | undefined {
        if (!isValidMachineResourceIdentifier(requestedResource)) {
            return undefined;
        }

        const rows = this.connection.prepare(`
            SELECT permission_catalogs.catalog_namespace,
                   permission_catalogs.resource_identifier,
                   customer_permission_scope_approvals.permission_id
            FROM permission_catalogs
            INNER JOIN customer_refs
                ON customer_refs.customer_id = ?
                AND customer_refs.status = 'active'
            LEFT JOIN customer_permission_catalog_approvals
                ON customer_permission_catalog_approvals.customer_id = customer_refs.customer_id
                AND customer_permission_catalog_approvals.catalog_namespace = permission_catalogs.catalog_namespace
            LEFT JOIN customer_permission_scope_approvals
                ON customer_permission_scope_approvals.customer_id = customer_permission_catalog_approvals.customer_id
                AND customer_permission_scope_approvals.catalog_namespace = customer_permission_catalog_approvals.catalog_namespace
            WHERE permission_catalogs.resource_identifier = ?
            ORDER BY customer_permission_scope_approvals.permission_id
        `).all(customerId, requestedResource) as PolicyRow[];

        if (rows.length === 0) {
            return undefined;
        }

        const first = rows[0];

        if (first === undefined) {
            return undefined;
        }

        if (
            !SlugSchema.safeParse(first.catalog_namespace).success ||
            !isValidMachineResourceIdentifier(first.resource_identifier) ||
            first.resource_identifier !== requestedResource
        ) {
            throw new TypeError('Machine token scope policy snapshot is invalid.');
        }

        const approvedPermissionIds: string[] = [];
        const uniquePermissionIds = new Set<string>();

        for (const row of rows) {
            if (
                row.catalog_namespace !== first.catalog_namespace ||
                row.resource_identifier !== first.resource_identifier
            ) {
                throw new TypeError('Machine token scope policy snapshot is ambiguous.');
            }

            if (row.permission_id === null) {
                continue;
            }

            if (
                !isValidPermissionId(row.permission_id) ||
                !belongsToNamespace(row.permission_id, first.catalog_namespace) ||
                uniquePermissionIds.has(row.permission_id)
            ) {
                throw new TypeError('Machine token scope policy snapshot contains an invalid permission.');
            }

            uniquePermissionIds.add(row.permission_id);
            approvedPermissionIds.push(row.permission_id);
        }

        return Object.freeze({
            resource: first.resource_identifier,
            approvedPermissionIds: Object.freeze(approvedPermissionIds),
        });
    }
}

const belongsToNamespace = (permissionId: string, namespace: string): boolean =>
    permissionId.startsWith(`${namespace}:`) || permissionId.startsWith(`${namespace}.`);
