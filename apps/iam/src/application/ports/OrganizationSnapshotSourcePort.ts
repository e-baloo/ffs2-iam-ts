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
import type {
    CustomerDirectoryRecord,
    NumberedPage,
    NumberedPageRequest,
    TenantDirectoryRecord,
} from './OrganizationDirectoryPort';

/**
 * One consistent, complete read of the Organization source. `watermark` is the source revision at which the whole
 * snapshot is consistent: every record is applied to the projection at that revision, which is correct when the
 * source revision is a global, monotonically increasing sequence (docs/04). A later event with a higher revision
 * then applies on top, and an earlier one is already reflected and is a no-op.
 */
export type OrganizationSnapshot = Readonly<{
    watermark: number;
    listCustomers(request?: NumberedPageRequest): Promise<NumberedPage<CustomerDirectoryRecord>>;
    listTenants(customerId: CustomerId, request?: NumberedPageRequest): Promise<NumberedPage<TenantDirectoryRecord>>;
}>;

/**
 * Source boundary of the snapshot resynchronization. Authentication of the source belongs to the adapter; any
 * exception from it means "the source could not be read" and never changes the projection by itself.
 */
export type OrganizationSnapshotSourcePort = Readonly<{
    /** Stable identity of the source (lowercase letters, digits and hyphens, at most 24), key of its checkpoint. */
    sourceId: string;
    openSnapshot(): Promise<OrganizationSnapshot>;
}>;
