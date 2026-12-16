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
import type { MachineTokenScopePolicySnapshot } from './MachineTokenScopePolicyPort';
import type { PermissionCatalogRevision } from '../../domain/authorization/PermissionCatalogImportDecision';

/** Transaction-scoped lookup of the currently imported catalog and customer-approved scope set. */
export type MachineTokenScopePolicyRepositoryPort = {
    findCatalogRevision(catalogNamespace: string): PermissionCatalogRevision | undefined;
    resolveApprovedPermissionIds(
        customerId: CustomerId,
        requestedResource: string
    ): MachineTokenScopePolicySnapshot | undefined;
};
