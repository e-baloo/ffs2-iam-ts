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
import { CustomerIdSchema } from '../../../domain/identifiers';
import { isValidPermissionId } from '../../../domain/authorization/PermissionSelector';
import {
    RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE,
} from '../../../domain/authorization/PermissionCatalogManifest';
import type {
    CustomerPermissionCatalogApproval,
    PermissionCatalogAdministrationRepositoryPort,
    PermissionCatalogApprovalCatalog,
} from '../../../application/ports/PermissionCatalogAdministrationRepositoryPort';
import { SlugSchema } from '../../../types/Slug';

type CatalogApprovalRow = {
    readonly catalog_namespace: string;
    readonly catalog_version: number;
    readonly manifest_sha256: string;
    readonly imported_by_operator_user_id: string | null;
    readonly permission_id: string | null;
};

type CustomerApprovalRow = {
    readonly permission_id: string | null;
};

const SHA256_HEX_PATTERN = /^[0-9a-f]{64}(?![\s\S])/;

/** Reads and replaces customer catalog approvals inside the caller's IAM transaction. */
export class SqlitePermissionCatalogAdministrationRepository implements PermissionCatalogAdministrationRepositoryPort {
    constructor(private readonly connection: Database.Database) {}

    findCatalogForApproval(catalogNamespace: string): PermissionCatalogApprovalCatalog | undefined {
        if (!isValidCatalogNamespace(catalogNamespace)) {
            return undefined;
        }

        const rows = this.connection.prepare(`
            SELECT permission_catalogs.catalog_namespace,
                   permission_catalogs.catalog_version,
                   permission_catalogs.manifest_sha256,
                   permission_catalogs.imported_by_operator_user_id,
                   permission_catalog_entries.permission_id
            FROM permission_catalogs
            LEFT JOIN permission_catalog_entries
                ON permission_catalog_entries.catalog_namespace = permission_catalogs.catalog_namespace
            WHERE permission_catalogs.catalog_namespace = ?
            ORDER BY permission_catalog_entries.permission_id
        `).all(catalogNamespace) as CatalogApprovalRow[];

        const first = rows[0];

        if (first === undefined) {
            return undefined;
        }

        if (
            first.catalog_namespace !== catalogNamespace ||
            !Number.isSafeInteger(first.catalog_version) ||
            first.catalog_version < 1 ||
            !SHA256_HEX_PATTERN.test(first.manifest_sha256) ||
            (first.imported_by_operator_user_id !== null && first.imported_by_operator_user_id.length === 0)
        ) {
            throw new TypeError('Permission catalog approval snapshot is invalid.');
        }

        const permissionIds = readPermissionIds(rows, catalogNamespace);

        return Object.freeze({
            catalogNamespace,
            revision: Object.freeze({
                catalogVersion: first.catalog_version,
                manifestSha256: first.manifest_sha256,
            }),
            permissionIds,
            ...(first.imported_by_operator_user_id === null
                ? {}
                : { importedByOperatorUserId: first.imported_by_operator_user_id }),
        });
    }

    findCustomerApproval(
        customerId: Parameters<PermissionCatalogAdministrationRepositoryPort['findCustomerApproval']>[0],
        catalogNamespace: string
    ): CustomerPermissionCatalogApproval | undefined {
        if (!CustomerIdSchema.safeParse(customerId).success || !isValidCatalogNamespace(catalogNamespace)) {
            return undefined;
        }

        const rows = this.connection.prepare(`
            SELECT customer_permission_scope_approvals.permission_id
            FROM customer_permission_catalog_approvals
            LEFT JOIN customer_permission_scope_approvals
                ON customer_permission_scope_approvals.customer_id = customer_permission_catalog_approvals.customer_id
                AND customer_permission_scope_approvals.catalog_namespace = customer_permission_catalog_approvals.catalog_namespace
            WHERE customer_permission_catalog_approvals.customer_id = ?
                AND customer_permission_catalog_approvals.catalog_namespace = ?
            ORDER BY customer_permission_scope_approvals.permission_id
        `).all(customerId, catalogNamespace) as CustomerApprovalRow[];

        if (rows.length === 0) {
            return undefined;
        }

        const permissionIds: string[] = [];

        for (const row of rows) {
            if (row.permission_id === null) {
                continue;
            }

            if (!isValidPermissionId(row.permission_id) || !belongsToNamespace(row.permission_id, catalogNamespace)) {
                throw new TypeError('Customer permission catalog approval is invalid.');
            }

            permissionIds.push(row.permission_id);
        }

        if (new Set(permissionIds).size !== permissionIds.length) {
            throw new TypeError('Customer permission catalog approval is duplicated.');
        }

        return Object.freeze({ permissionIds: Object.freeze(permissionIds) });
    }

    replaceCustomerApproval(
        input: Parameters<PermissionCatalogAdministrationRepositoryPort['replaceCustomerApproval']>[0]
    ): void {
        if (
            !CustomerIdSchema.safeParse(input.customerId).success ||
            !isValidCatalogNamespace(input.catalogNamespace) ||
            !Number.isSafeInteger(input.approvedAtMs) ||
            input.approvedAtMs < 0 ||
            input.approvedByOperatorUserId.length === 0 ||
            !Array.isArray(input.permissionIds) ||
            input.permissionIds.some(
                permissionId =>
                    !isValidPermissionId(permissionId) || !belongsToNamespace(permissionId, input.catalogNamespace)
            ) ||
            new Set(input.permissionIds).size !== input.permissionIds.length
        ) {
            throw new TypeError('Customer permission catalog approval is invalid.');
        }

        this.connection.prepare(`
            INSERT INTO customer_permission_catalog_approvals (
                customer_id, catalog_namespace, approved_at_ms, approved_by_operator_user_id
            ) VALUES (?, ?, ?, ?)
            ON CONFLICT (customer_id, catalog_namespace) DO UPDATE SET
                approved_at_ms = excluded.approved_at_ms,
                approved_by_operator_user_id = excluded.approved_by_operator_user_id
        `).run(
            input.customerId,
            input.catalogNamespace,
            input.approvedAtMs,
            input.approvedByOperatorUserId
        );

        this.connection.prepare(`
            DELETE FROM customer_permission_scope_approvals
            WHERE customer_id = ? AND catalog_namespace = ?
        `).run(input.customerId, input.catalogNamespace);

        const insertPermission = this.connection.prepare(`
            INSERT INTO customer_permission_scope_approvals (
                customer_id, catalog_namespace, permission_id, approved_at_ms
            ) VALUES (?, ?, ?, ?)
        `);

        for (const permissionId of input.permissionIds) {
            insertPermission.run(input.customerId, input.catalogNamespace, permissionId, input.approvedAtMs);
        }
    }
}

const readPermissionIds = (rows: readonly CatalogApprovalRow[], catalogNamespace: string): readonly string[] => {
    const permissionIds: string[] = [];

    for (const row of rows) {
        if (row.catalog_namespace !== catalogNamespace || row.permission_id === null) {
            continue;
        }

        if (!isValidPermissionId(row.permission_id) || !belongsToNamespace(row.permission_id, catalogNamespace)) {
            throw new TypeError('Permission catalog approval snapshot contains an invalid permission.');
        }

        permissionIds.push(row.permission_id);
    }

    if (new Set(permissionIds).size !== permissionIds.length) {
        throw new TypeError('Permission catalog approval snapshot contains duplicate permissions.');
    }

    return Object.freeze(permissionIds);
};

const isValidCatalogNamespace = (value: string): boolean =>
    SlugSchema.safeParse(value).success && value !== RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE;

const belongsToNamespace = (permissionId: string, namespace: string): boolean =>
    permissionId.startsWith(`${namespace}:`) || permissionId.startsWith(`${namespace}.`);
