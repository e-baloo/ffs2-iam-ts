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

import { CustomerIdSchema } from '../../domain/identifiers';
import { SlugSchema } from '../../types/Slug';
import { RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE } from '../../domain/authorization/PermissionCatalogManifest';
import {
    buildNumberedPage,
    normalizeNumberedPageRequest,
    type NumberedPage,
    type NumberedPageRequest,
} from '../pagination/NumberedPage';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';

type Revision = Readonly<{ catalog_version: number; manifest_sha256: string }>;

/** One imported catalog without its PermissionIds, which are a separate bounded page. */
export type PermissionCatalogListItem = Readonly<{
    catalog_namespace: string;
    resource_identifier: string;
    revision: Revision;
    permission_count: number;
    imported_at_ms: number;
    imported_by_operator_user_id: string | null;
}>;

/** One customer's approval of a catalog; the scope PermissionIds are a separate bounded page. */
export type CustomerCatalogApprovalItem = Readonly<{
    catalog_namespace: string;
    customer_id: string;
    /** Catalog revision as it is now; compare with the revision the operator reviewed before approving again. */
    current_revision: Revision;
    approved_permission_count: number;
    approved_at_ms: number;
    approved_by_operator_user_id: string | null;
}>;

export type PermissionIdListItem = Readonly<{ permission_id: string }>;

/**
 * Read-only views of imported permission catalogs and of one customer's approvals of them, for an operator
 * (ADR-074). It does not authorize: the caller must already be an active platform operator through the operator
 * guard, which is all a read needs. Each page reads its count and items in one transaction. Collections that can
 * grow without bound (PermissionIds) are separate pages (ADR-029). An absent catalog or approval, and a malformed
 * identifier, are `undefined`; an unknown customer has an empty approval list. An invalid page request throws.
 */
export class ReadPermissionCatalogsService {
    constructor(private readonly unitOfWork: IamUnitOfWorkPort) {}

    listCatalogs(command: NumberedPageRequest = {}): NumberedPage<PermissionCatalogListItem> {
        const request = normalizeNumberedPageRequest(command);

        return this.unitOfWork.runInTransaction(transaction => {
            const { items, totalItems } = transaction.permissionCatalogs.listCatalogs(offsetOf(request));

            return buildNumberedPage(items.map(toCatalogItem), totalItems, request);
        });
    }

    getCatalog(catalogNamespace: string): PermissionCatalogListItem | undefined {
        return isNamespace(catalogNamespace)
            ? this.unitOfWork.runInTransaction(transaction => {
                  const summary = transaction.permissionCatalogs.findCatalogSummary(catalogNamespace);

                  return summary === undefined ? undefined : toCatalogItem(summary);
              })
            : undefined;
    }

    listCatalogPermissions(
        catalogNamespace: string,
        command: NumberedPageRequest = {}
    ): NumberedPage<PermissionIdListItem> | undefined {
        const request = normalizeNumberedPageRequest(command);

        if (!isNamespace(catalogNamespace)) {
            return undefined;
        }

        return this.unitOfWork.runInTransaction(transaction => {
            if (transaction.permissionCatalogs.findCatalogSummary(catalogNamespace) === undefined) {
                return undefined;
            }

            const { items, totalItems } = transaction.permissionCatalogs.listCatalogPermissionIds(
                catalogNamespace,
                offsetOf(request)
            );

            return buildNumberedPage(items.map(toPermissionItem), totalItems, request);
        });
    }

    listCustomerApprovals(
        customerId: string,
        command: NumberedPageRequest = {}
    ): NumberedPage<CustomerCatalogApprovalItem> | undefined {
        const request = normalizeNumberedPageRequest(command);
        const parsed = CustomerIdSchema.safeParse(customerId);

        if (!parsed.success) {
            return undefined;
        }

        return this.unitOfWork.runInTransaction(transaction => {
            const { items, totalItems } = transaction.permissionCatalogs.listCustomerApprovals(parsed.data, offsetOf(request));

            return buildNumberedPage(
                items.map(item => toApprovalItem(parsed.data, item)),
                totalItems,
                request
            );
        });
    }

    getCustomerApproval(customerId: string, catalogNamespace: string): CustomerCatalogApprovalItem | undefined {
        const parsed = CustomerIdSchema.safeParse(customerId);

        if (!parsed.success || !isNamespace(catalogNamespace)) {
            return undefined;
        }

        return this.unitOfWork.runInTransaction(transaction => {
            const summary = transaction.permissionCatalogs.findCustomerApprovalSummary(parsed.data, catalogNamespace);

            return summary === undefined ? undefined : toApprovalItem(parsed.data, summary);
        });
    }

    listCustomerApprovalPermissions(
        customerId: string,
        catalogNamespace: string,
        command: NumberedPageRequest = {}
    ): NumberedPage<PermissionIdListItem> | undefined {
        const request = normalizeNumberedPageRequest(command);
        const parsed = CustomerIdSchema.safeParse(customerId);

        if (!parsed.success || !isNamespace(catalogNamespace)) {
            return undefined;
        }

        return this.unitOfWork.runInTransaction(transaction => {
            if (transaction.permissionCatalogs.findCustomerApprovalSummary(parsed.data, catalogNamespace) === undefined) {
                return undefined;
            }

            const { items, totalItems } = transaction.permissionCatalogs.listCustomerApprovalPermissionIds(
                parsed.data,
                catalogNamespace,
                offsetOf(request)
            );

            return buildNumberedPage(items.map(toPermissionItem), totalItems, request);
        });
    }
}

const isNamespace = (value: unknown): value is string =>
    typeof value === 'string' && SlugSchema.safeParse(value).success && value !== RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE;

const offsetOf = (request: Required<NumberedPageRequest>) =>
    Object.freeze({
        offset: (request.page - 1) * request.page_size,
        limit: request.page_size,
    });

const toPermissionItem = (permissionId: string): PermissionIdListItem => Object.freeze({ permission_id: permissionId });

const toRevision = (revision: Readonly<{ catalogVersion: number; manifestSha256: string }>): Revision =>
    Object.freeze({
        catalog_version: revision.catalogVersion,
        manifest_sha256: revision.manifestSha256,
    });

const toCatalogItem = (summary: {
    catalogNamespace: string;
    resourceIdentifier: string;
    revision: Readonly<{ catalogVersion: number; manifestSha256: string }>;
    permissionCount: number;
    importedAtMs: number;
    importedByOperatorUserId?: string;
}): PermissionCatalogListItem =>
    Object.freeze({
        catalog_namespace: summary.catalogNamespace,
        resource_identifier: summary.resourceIdentifier,
        revision: toRevision(summary.revision),
        permission_count: summary.permissionCount,
        imported_at_ms: summary.importedAtMs,
        imported_by_operator_user_id: summary.importedByOperatorUserId ?? null,
    });

const toApprovalItem = (
    customerId: string,
    summary: {
        catalogNamespace: string;
        currentRevision: Readonly<{
            catalogVersion: number;
            manifestSha256: string;
        }>;
        approvedPermissionCount: number;
        approvedAtMs: number;
        approvedByOperatorUserId?: string;
    }
): CustomerCatalogApprovalItem =>
    Object.freeze({
        catalog_namespace: summary.catalogNamespace,
        customer_id: customerId,
        current_revision: toRevision(summary.currentRevision),
        approved_permission_count: summary.approvedPermissionCount,
        approved_at_ms: summary.approvedAtMs,
        approved_by_operator_user_id: summary.approvedByOperatorUserId ?? null,
    });
