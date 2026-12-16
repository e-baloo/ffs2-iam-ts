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

/** Transaction-scoped catalog administration; never exposed through the machine token read port. */
export type PermissionCatalogAdministrationRepositoryPort = {
    findCatalog(catalogNamespace: string): PermissionCatalogSnapshot | undefined;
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
