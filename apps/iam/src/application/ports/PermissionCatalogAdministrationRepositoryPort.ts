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

export type PermissionCatalogApprovalCatalog = Readonly<{
    catalogNamespace: string;
    revision: PermissionCatalogRevision;
    permissionIds: readonly string[];
    importedByOperatorUserId?: string;
}>;

/** An absent row means the catalog is not available to the customer; an empty set is an approval of zero scopes. */
export type CustomerPermissionCatalogApproval = Readonly<{
    permissionIds: readonly string[];
}>;

/** Transaction-scoped catalog administration; never exposed through the machine token read port. */
export type PermissionCatalogAdministrationRepositoryPort = {
    findCatalogForApproval(catalogNamespace: string): PermissionCatalogApprovalCatalog | undefined;
    findCustomerApproval(
        customerId: CustomerId,
        catalogNamespace: string
    ): CustomerPermissionCatalogApproval | undefined;
    replaceCustomerApproval(input: Readonly<{
        customerId: CustomerId;
        catalogNamespace: string;
        permissionIds: readonly string[];
        approvedAtMs: number;
        approvedByOperatorUserId: string;
    }>): void;
};
