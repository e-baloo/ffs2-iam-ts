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
import { isValidMachineResourceIdentifier } from '../../../domain/authorization/MachineTokenAudience';
import {
    RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE,
} from '../../../domain/authorization/PermissionCatalogManifest';
import type {
    CustomerPermissionCatalogApproval,
    CustomerPermissionCatalogApprovalSummary,
    PermissionCatalogAdministrationRepositoryPort,
    PermissionCatalogPageQuery,
    PermissionCatalogSnapshot,
    PermissionCatalogSummary,
} from '../../../application/ports/PermissionCatalogAdministrationRepositoryPort';
import { SlugSchema } from '../../../types/Slug';

type CatalogApprovalRow = {
    readonly catalog_namespace: string;
    readonly resource_identifier: string;
    readonly catalog_version: number;
    readonly manifest_sha256: string;
    readonly imported_by_operator_user_id: string | null;
    readonly permission_id: string | null;
};

type CustomerApprovalRow = {
    readonly permission_id: string | null;
};

type CatalogSummaryRow = {
    readonly catalog_namespace: string;
    readonly resource_identifier: string;
    readonly catalog_version: number;
    readonly manifest_sha256: string;
    readonly imported_at_ms: number;
    readonly imported_by_operator_user_id: string | null;
    readonly permission_count: number;
};

type ApprovalSummaryRow = {
    readonly catalog_namespace: string;
    readonly catalog_version: number;
    readonly manifest_sha256: string;
    readonly approved_at_ms: number;
    readonly approved_by_operator_user_id: string | null;
    readonly approved_permission_count: number;
};

const APPROVAL_SUMMARY_SELECT = `
    SELECT a.catalog_namespace, c.catalog_version, c.manifest_sha256, a.approved_at_ms,
           a.approved_by_operator_user_id,
           (SELECT count(*) FROM customer_permission_scope_approvals s
             WHERE s.customer_id = a.customer_id AND s.catalog_namespace = a.catalog_namespace)
               AS approved_permission_count
    FROM customer_permission_catalog_approvals a
    JOIN permission_catalogs c ON c.catalog_namespace = a.catalog_namespace
`;

const EMPTY_IDS_PAGE = Object.freeze({ items: Object.freeze([] as readonly string[]), totalItems: 0 });

const assertPageQuery = (query: PermissionCatalogPageQuery): void => {
    if (!Number.isSafeInteger(query?.offset) || query.offset < 0 || !Number.isSafeInteger(query.limit) || query.limit < 1) {
        throw new TypeError('Permission catalog page query is invalid.');
    }
};

const toCatalogSummary = (row: CatalogSummaryRow): PermissionCatalogSummary =>
    Object.freeze({
        catalogNamespace: row.catalog_namespace,
        resourceIdentifier: row.resource_identifier,
        revision: Object.freeze({ catalogVersion: row.catalog_version, manifestSha256: row.manifest_sha256 }),
        permissionCount: row.permission_count,
        importedAtMs: row.imported_at_ms,
        ...(row.imported_by_operator_user_id === null ? {} : { importedByOperatorUserId: row.imported_by_operator_user_id }),
    });

const toApprovalSummary = (row: ApprovalSummaryRow): CustomerPermissionCatalogApprovalSummary =>
    Object.freeze({
        catalogNamespace: row.catalog_namespace,
        currentRevision: Object.freeze({ catalogVersion: row.catalog_version, manifestSha256: row.manifest_sha256 }),
        approvedPermissionCount: row.approved_permission_count,
        approvedAtMs: row.approved_at_ms,
        ...(row.approved_by_operator_user_id === null ? {} : { approvedByOperatorUserId: row.approved_by_operator_user_id }),
    });

const SHA256_HEX_PATTERN = /^[0-9a-f]{64}(?![\s\S])/;

/** Reads, imports and approves permission catalogs inside the caller's IAM transaction. */
export class SqlitePermissionCatalogAdministrationRepository implements PermissionCatalogAdministrationRepositoryPort {
    constructor(private readonly connection: Database.Database) {}

    findCatalog(catalogNamespace: string): PermissionCatalogSnapshot | undefined {
        if (!isValidCatalogNamespace(catalogNamespace)) {
            return undefined;
        }

        const rows = this.connection.prepare(`
            SELECT permission_catalogs.catalog_namespace,
                   permission_catalogs.resource_identifier,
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
            !isValidMachineResourceIdentifier(first.resource_identifier) ||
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
            resourceIdentifier: first.resource_identifier,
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

    findCatalogPermission(catalogNamespace: string, permissionId: string): Readonly<{ resourceIdentifier: string }> | undefined {
        if (!isValidCatalogNamespace(catalogNamespace) || !isValidPermissionId(permissionId)) {
            return undefined;
        }

        const row = this.connection
            .prepare(`
                SELECT permission_catalogs.resource_identifier
                FROM permission_catalog_entries
                INNER JOIN permission_catalogs
                    ON permission_catalogs.catalog_namespace = permission_catalog_entries.catalog_namespace
                WHERE permission_catalog_entries.catalog_namespace = ? AND permission_catalog_entries.permission_id = ?
            `)
            .get(catalogNamespace, permissionId) as { readonly resource_identifier: string } | undefined;

        if (row === undefined) {
            return undefined;
        }

        // Only the rows read are checked; the schema and the import guard the rest, and `findCatalog` checks a whole snapshot.
        if (!belongsToNamespace(permissionId, catalogNamespace) || !isValidMachineResourceIdentifier(row.resource_identifier)) {
            throw new TypeError('Permission catalog entry is invalid.');
        }

        return Object.freeze({ resourceIdentifier: row.resource_identifier });
    }

    listCatalogs(query: PermissionCatalogPageQuery): Readonly<{ items: readonly PermissionCatalogSummary[]; totalItems: number }> {
        assertPageQuery(query);

        const total = this.connection.prepare('SELECT count(*) AS total_items FROM permission_catalogs').get() as {
            readonly total_items: number;
        };
        const rows = this.connection.prepare(`
            SELECT c.catalog_namespace, c.resource_identifier, c.catalog_version, c.manifest_sha256, c.imported_at_ms,
                   c.imported_by_operator_user_id,
                   (SELECT count(*) FROM permission_catalog_entries e WHERE e.catalog_namespace = c.catalog_namespace)
                       AS permission_count
            FROM permission_catalogs c
            ORDER BY c.catalog_namespace
            LIMIT ? OFFSET ?
        `).all(query.limit, query.offset) as readonly CatalogSummaryRow[];

        return Object.freeze({ items: Object.freeze(rows.map(toCatalogSummary)), totalItems: total.total_items });
    }

    findCatalogSummary(catalogNamespace: string): PermissionCatalogSummary | undefined {
        if (!isValidCatalogNamespace(catalogNamespace)) {
            return undefined;
        }

        const row = this.connection.prepare(`
            SELECT c.catalog_namespace, c.resource_identifier, c.catalog_version, c.manifest_sha256, c.imported_at_ms,
                   c.imported_by_operator_user_id,
                   (SELECT count(*) FROM permission_catalog_entries e WHERE e.catalog_namespace = c.catalog_namespace)
                       AS permission_count
            FROM permission_catalogs c
            WHERE c.catalog_namespace = ?
        `).get(catalogNamespace) as CatalogSummaryRow | undefined;

        return row === undefined ? undefined : toCatalogSummary(row);
    }

    listCatalogPermissionIds(
        catalogNamespace: string,
        query: PermissionCatalogPageQuery
    ): Readonly<{ items: readonly string[]; totalItems: number }> {
        assertPageQuery(query);

        if (!isValidCatalogNamespace(catalogNamespace)) {
            return EMPTY_IDS_PAGE;
        }

        const total = this.connection
            .prepare('SELECT count(*) AS total_items FROM permission_catalog_entries WHERE catalog_namespace = ?')
            .get(catalogNamespace) as { readonly total_items: number };
        const rows = this.connection.prepare(`
            SELECT permission_id FROM permission_catalog_entries
            WHERE catalog_namespace = ? ORDER BY permission_id LIMIT ? OFFSET ?
        `).all(catalogNamespace, query.limit, query.offset) as readonly { readonly permission_id: string }[];

        return Object.freeze({ items: Object.freeze(rows.map(row => row.permission_id)), totalItems: total.total_items });
    }

    listCustomerApprovals(
        customerId: Parameters<PermissionCatalogAdministrationRepositoryPort['listCustomerApprovals']>[0],
        query: PermissionCatalogPageQuery
    ): Readonly<{ items: readonly CustomerPermissionCatalogApprovalSummary[]; totalItems: number }> {
        assertPageQuery(query);

        if (!CustomerIdSchema.safeParse(customerId).success) {
            throw new TypeError('Customer permission catalog approval list query is invalid.');
        }

        const total = this.connection
            .prepare('SELECT count(*) AS total_items FROM customer_permission_catalog_approvals WHERE customer_id = ?')
            .get(customerId) as { readonly total_items: number };
        const rows = this.connection.prepare(`
            ${APPROVAL_SUMMARY_SELECT}
            WHERE a.customer_id = ?
            ORDER BY a.catalog_namespace
            LIMIT ? OFFSET ?
        `).all(customerId, query.limit, query.offset) as readonly ApprovalSummaryRow[];

        return Object.freeze({ items: Object.freeze(rows.map(toApprovalSummary)), totalItems: total.total_items });
    }

    findCustomerApprovalSummary(
        customerId: Parameters<PermissionCatalogAdministrationRepositoryPort['findCustomerApprovalSummary']>[0],
        catalogNamespace: string
    ): CustomerPermissionCatalogApprovalSummary | undefined {
        if (!CustomerIdSchema.safeParse(customerId).success || !isValidCatalogNamespace(catalogNamespace)) {
            return undefined;
        }

        const row = this.connection.prepare(`
            ${APPROVAL_SUMMARY_SELECT}
            WHERE a.customer_id = ? AND a.catalog_namespace = ?
        `).get(customerId, catalogNamespace) as ApprovalSummaryRow | undefined;

        return row === undefined ? undefined : toApprovalSummary(row);
    }

    listCustomerApprovalPermissionIds(
        customerId: Parameters<PermissionCatalogAdministrationRepositoryPort['listCustomerApprovalPermissionIds']>[0],
        catalogNamespace: string,
        query: PermissionCatalogPageQuery
    ): Readonly<{ items: readonly string[]; totalItems: number }> {
        assertPageQuery(query);

        if (!CustomerIdSchema.safeParse(customerId).success || !isValidCatalogNamespace(catalogNamespace)) {
            return EMPTY_IDS_PAGE;
        }

        const total = this.connection.prepare(`
            SELECT count(*) AS total_items FROM customer_permission_scope_approvals
            WHERE customer_id = ? AND catalog_namespace = ?
        `).get(customerId, catalogNamespace) as { readonly total_items: number };
        const rows = this.connection.prepare(`
            SELECT permission_id FROM customer_permission_scope_approvals
            WHERE customer_id = ? AND catalog_namespace = ?
            ORDER BY permission_id LIMIT ? OFFSET ?
        `).all(customerId, catalogNamespace, query.limit, query.offset) as readonly { readonly permission_id: string }[];

        return Object.freeze({ items: Object.freeze(rows.map(row => row.permission_id)), totalItems: total.total_items });
    }

    findCatalogNamespaceByResourceIdentifier(resourceIdentifier: string): string | undefined {
        if (!isValidMachineResourceIdentifier(resourceIdentifier)) {
            return undefined;
        }

        const row = this.connection.prepare(`
            SELECT catalog_namespace FROM permission_catalogs WHERE resource_identifier = ?
        `).get(resourceIdentifier) as { readonly catalog_namespace: string } | undefined;

        return row?.catalog_namespace;
    }

    findReferencedPermissionIds(catalogNamespace: string, permissionIds: readonly string[]): readonly string[] {
        if (!isValidCatalogNamespace(catalogNamespace) || !Array.isArray(permissionIds)) {
            throw new TypeError('Permission reference lookup is invalid.');
        }

        const findCustomerScopeReference = this.connection.prepare(`
            SELECT 1 FROM customer_permission_scope_approvals
            WHERE catalog_namespace = ? AND permission_id = ?
            LIMIT 1
        `);
        const findRoleReference = this.connection.prepare(
            'SELECT 1 FROM role_permissions WHERE permission_id = ? LIMIT 1'
        );
        const referenced: string[] = [];

        for (const permissionId of new Set(permissionIds)) {
            if (
                findCustomerScopeReference.get(catalogNamespace, permissionId) !== undefined ||
                findRoleReference.get(permissionId) !== undefined
            ) {
                referenced.push(permissionId);
            }
        }

        return Object.freeze(referenced.sort());
    }

    applyCatalogImport(
        input: Parameters<PermissionCatalogAdministrationRepositoryPort['applyCatalogImport']>[0]
    ): void {
        if (
            !isValidCatalogNamespace(input.catalogNamespace) ||
            !isValidMachineResourceIdentifier(input.resourceIdentifier) ||
            !Number.isSafeInteger(input.revision?.catalogVersion) ||
            input.revision.catalogVersion < 1 ||
            !SHA256_HEX_PATTERN.test(input.revision.manifestSha256) ||
            !Number.isSafeInteger(input.importedAtMs) ||
            input.importedAtMs < 0 ||
            typeof input.importedByOperatorUserId !== 'string' ||
            input.importedByOperatorUserId.length === 0 ||
            !Array.isArray(input.permissionIds) ||
            input.permissionIds.some(
                permissionId =>
                    !isValidPermissionId(permissionId) || !belongsToNamespace(permissionId, input.catalogNamespace)
            ) ||
            new Set(input.permissionIds).size !== input.permissionIds.length
        ) {
            throw new TypeError('Permission catalog import is invalid.');
        }

        const updated = this.connection.prepare(`
            UPDATE permission_catalogs
            SET catalog_version = ?,
                manifest_sha256 = ?,
                imported_at_ms = ?,
                imported_by_operator_user_id = ?
            WHERE catalog_namespace = ?
                AND resource_identifier = ?
                AND catalog_version < ?
        `).run(
            input.revision.catalogVersion,
            input.revision.manifestSha256,
            input.importedAtMs,
            input.importedByOperatorUserId,
            input.catalogNamespace,
            input.resourceIdentifier,
            input.revision.catalogVersion
        );

        if (updated.changes === 0) {
            // Plain INSERT: an existing namespace or resource that was not advanced above fails on its key.
            this.connection.prepare(`
                INSERT INTO permission_catalogs (
                    catalog_namespace, resource_identifier, catalog_version, manifest_sha256,
                    imported_at_ms, imported_by_operator_user_id
                ) VALUES (?, ?, ?, ?, ?, ?)
            `).run(
                input.catalogNamespace,
                input.resourceIdentifier,
                input.revision.catalogVersion,
                input.revision.manifestSha256,
                input.importedAtMs,
                input.importedByOperatorUserId
            );
        }

        const currentRows = this.connection.prepare(`
            SELECT permission_id FROM permission_catalog_entries WHERE catalog_namespace = ?
        `).all(input.catalogNamespace) as readonly { readonly permission_id: string }[];
        const current = new Set(currentRows.map(row => row.permission_id));
        const next = new Set(input.permissionIds);
        // Removal relies on the ON DELETE RESTRICT foreign keys as a last line of defense against dangling approvals.
        const deleteEntry = this.connection.prepare(`
            DELETE FROM permission_catalog_entries WHERE catalog_namespace = ? AND permission_id = ?
        `);
        const insertEntry = this.connection.prepare(`
            INSERT INTO permission_catalog_entries (catalog_namespace, permission_id) VALUES (?, ?)
        `);

        for (const permissionId of current) {
            if (!next.has(permissionId)) {
                deleteEntry.run(input.catalogNamespace, permissionId);
            }
        }

        for (const permissionId of next) {
            if (!current.has(permissionId)) {
                insertEntry.run(input.catalogNamespace, permissionId);
            }
        }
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

    isPermissionApprovedForCustomer(
        customerId: Parameters<PermissionCatalogAdministrationRepositoryPort['isPermissionApprovedForCustomer']>[0],
        catalogNamespace: string,
        permissionId: string
    ): boolean {
        if (
            !CustomerIdSchema.safeParse(customerId).success ||
            !isValidCatalogNamespace(catalogNamespace) ||
            !isValidPermissionId(permissionId)
        ) {
            return false;
        }

        const row = this.connection
            .prepare(`
                SELECT 1 AS approved
                FROM customer_permission_catalog_approvals
                INNER JOIN customer_permission_scope_approvals
                    ON customer_permission_scope_approvals.customer_id = customer_permission_catalog_approvals.customer_id
                    AND customer_permission_scope_approvals.catalog_namespace = customer_permission_catalog_approvals.catalog_namespace
                WHERE customer_permission_catalog_approvals.customer_id = ?
                    AND customer_permission_catalog_approvals.catalog_namespace = ?
                    AND customer_permission_scope_approvals.permission_id = ?
            `)
            .get(customerId, catalogNamespace, permissionId);

        if (row === undefined) {
            return false;
        }

        if (!belongsToNamespace(permissionId, catalogNamespace)) {
            throw new TypeError('Customer permission catalog approval is invalid.');
        }

        return true;
    }

    findCustomerRoleReferencedPermissionIds(
        customerId: Parameters<PermissionCatalogAdministrationRepositoryPort['findCustomerRoleReferencedPermissionIds']>[0],
        catalogNamespace: string
    ): readonly string[] {
        if (!CustomerIdSchema.safeParse(customerId).success || !isValidCatalogNamespace(catalogNamespace)) {
            throw new TypeError('Customer role reference lookup is invalid.');
        }

        const rows = this.connection.prepare(`
            SELECT DISTINCT role_permissions.permission_id
            FROM role_permissions
            JOIN roles ON roles.role_id = role_permissions.role_id
            WHERE roles.customer_id = @customerId
                AND substr(role_permissions.permission_id, 1, length(@catalogNamespace) + 1)
                    IN (@catalogNamespace || ':', @catalogNamespace || '.')
            ORDER BY role_permissions.permission_id
        `).all({ customerId, catalogNamespace }) as readonly { readonly permission_id: string }[];

        return Object.freeze(rows.map(row => row.permission_id));
    }

    revokeCustomerApproval(
        input: Parameters<PermissionCatalogAdministrationRepositoryPort['revokeCustomerApproval']>[0]
    ): boolean {
        if (!CustomerIdSchema.safeParse(input.customerId).success || !isValidCatalogNamespace(input.catalogNamespace)) {
            throw new TypeError('Customer permission catalog revocation is invalid.');
        }

        // Scope approvals reference the availability row (ON DELETE RESTRICT), so they go first.
        this.connection.prepare(`
            DELETE FROM customer_permission_scope_approvals WHERE customer_id = ? AND catalog_namespace = ?
        `).run(input.customerId, input.catalogNamespace);

        return (
            this.connection.prepare(`
                DELETE FROM customer_permission_catalog_approvals WHERE customer_id = ? AND catalog_namespace = ?
            `).run(input.customerId, input.catalogNamespace).changes === 1
        );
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
