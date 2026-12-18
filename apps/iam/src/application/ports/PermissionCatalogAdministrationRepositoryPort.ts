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

import type { CustomerId } from '../../domain/identifiers';
import type { PermissionCatalogRevision } from '../../domain/authorization/PermissionCatalogImportDecision';

export type PermissionCatalogSnapshot = Readonly<{
    catalogNamespace: string;
    resourceIdentifier: string;
    revision: PermissionCatalogRevision;
    permissionIds: readonly string[];
    /** Absent for rows created before operator provenance existed; such revisions cannot be approved. */
    importedByOperatorUserId?: string;
}>;

/** An absent row means the catalog is not available to the customer; an empty set is an approval of zero scopes. */
export type CustomerPermissionCatalogApproval = Readonly<{
    permissionIds: readonly string[];
}>;

export type PermissionCatalogPageQuery = Readonly<{ offset: number; limit: number }>;

/** One imported catalog without its PermissionIds, which are read as a separate bounded page. */
export type PermissionCatalogSummary = Readonly<{
    catalogNamespace: string;
    resourceIdentifier: string;
    revision: PermissionCatalogRevision;
    permissionCount: number;
    importedAtMs: number;
    importedByOperatorUserId?: string;
}>;

/** One customer's availability approval of a catalog, without its scope PermissionIds. */
export type CustomerPermissionCatalogApprovalSummary = Readonly<{
    catalogNamespace: string;
    /** Revision of the catalog as it is now, not as it was when the approval was recorded. */
    currentRevision: PermissionCatalogRevision;
    approvedPermissionCount: number;
    approvedAtMs: number;
    approvedByOperatorUserId?: string;
}>;

/** Transaction-scoped catalog administration; never exposed through the machine token read port. */
export type PermissionCatalogAdministrationRepositoryPort = {
    findCatalog(catalogNamespace: string): PermissionCatalogSnapshot | undefined;
    /**
     * Hot-path membership test: the resource identifier of the catalog when that catalog currently lists this exact
     * PermissionId, `undefined` otherwise (unknown catalog or namespace, or PermissionId not listed). It costs one
     * keyed lookup whatever the catalog size, and checks only the rows it reads; a corrupt row throws, so a decision
     * fails closed. Use `findCatalog` when the whole snapshot is needed.
     */
    findCatalogPermission(catalogNamespace: string, permissionId: string): Readonly<{ resourceIdentifier: string }> | undefined;
    /** Catalogs ordered by namespace; count and page come from the same read. Read side only. */
    listCatalogs(query: PermissionCatalogPageQuery): Readonly<{ items: readonly PermissionCatalogSummary[]; totalItems: number }>;
    findCatalogSummary(catalogNamespace: string): PermissionCatalogSummary | undefined;
    /** PermissionIds of one catalog ordered lexically; an unknown catalog is an empty page, so check existence first. */
    listCatalogPermissionIds(
        catalogNamespace: string,
        query: PermissionCatalogPageQuery
    ): Readonly<{ items: readonly string[]; totalItems: number }>;
    /** One customer's approvals ordered by namespace. An unknown customer is an empty page. */
    listCustomerApprovals(
        customerId: CustomerId,
        query: PermissionCatalogPageQuery
    ): Readonly<{ items: readonly CustomerPermissionCatalogApprovalSummary[]; totalItems: number }>;
    findCustomerApprovalSummary(
        customerId: CustomerId,
        catalogNamespace: string
    ): CustomerPermissionCatalogApprovalSummary | undefined;
    /** Approved scope PermissionIds of one customer approval ordered lexically; an absent approval is an empty page. */
    listCustomerApprovalPermissionIds(
        customerId: CustomerId,
        catalogNamespace: string,
        query: PermissionCatalogPageQuery
    ): Readonly<{ items: readonly string[]; totalItems: number }>;
    /** Namespace that currently owns an exact resource identifier, if any. */
    findCatalogNamespaceByResourceIdentifier(resourceIdentifier: string): string | undefined;
    /**
     * Subset of `permissionIds` still referenced by retained IAM state (customer scope approvals and role
     * allow/deny entries). A catalog revision may not remove any of them.
     */
    findReferencedPermissionIds(catalogNamespace: string, permissionIds: readonly string[]): readonly string[];
    /** Creates or advances the catalog row and replaces its complete entry set. Callers check references first. */
    applyCatalogImport(input: Readonly<{
        catalogNamespace: string;
        resourceIdentifier: string;
        revision: PermissionCatalogRevision;
        permissionIds: readonly string[];
        importedAtMs: number;
        importedByOperatorUserId: string;
    }>): void;
    findCustomerApproval(
        customerId: CustomerId,
        catalogNamespace: string
    ): CustomerPermissionCatalogApproval | undefined;
    /**
     * Hot-path test: whether this customer's approval of the catalog includes this exact PermissionId. One keyed
     * lookup whatever the approval size; a corrupt row throws. Use `findCustomerApproval` for the whole approval.
     */
    isPermissionApprovedForCustomer(customerId: CustomerId, catalogNamespace: string, permissionId: string): boolean;
    /**
     * Subset of the catalog's PermissionIds that any role owned by this customer (customer- or tenant-scoped)
     * still allows or denies. Revocation of the customer's availability is fenced by it.
     */
    findCustomerRoleReferencedPermissionIds(customerId: CustomerId, catalogNamespace: string): readonly string[];
    /** Removes the customer's availability approval and all its scope approvals; false when none existed. */
    revokeCustomerApproval(input: Readonly<{ customerId: CustomerId; catalogNamespace: string }>): boolean;
    replaceCustomerApproval(input: Readonly<{
        customerId: CustomerId;
        catalogNamespace: string;
        permissionIds: readonly string[];
        approvedAtMs: number;
        approvedByOperatorUserId: string;
    }>): void;
};
