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

import type { CustomerId, TenantId } from '../../domain/identifiers';
import type { OrganizationStatus } from '../../domain/organization';

/** Numbered-page request shared by the internal Organization directory lists. */
export interface NumberedPageRequest {
    readonly page?: number;
    readonly page_size?: number;
}

/** Coherent numbered-page result using the approved logical response envelope. */
export interface NumberedPage<TItem> {
    readonly items: readonly TItem[];
    readonly pagination: Readonly<{
        page: number;
        page_size: number;
        total_items: number;
        total_pages: number;
    }>;
}

/** Trusted directory record; labels are display data, never authorization keys. */
export interface CustomerDirectoryRecord {
    readonly id: CustomerId;
    readonly label: string;
    readonly status: OrganizationStatus;
}

/** Tenant identity uses the customer-scoped source pair; `slug` is the canonical TenantId. */
export interface TenantDirectoryRecord {
    readonly customer_id: CustomerId;
    readonly slug: TenantId;
    readonly label: string;
    readonly status: OrganizationStatus;
}

/**
 * Internal read-only Organization source. It is not an HTTP/public directory
 * contract or an authorization boundary: callers must apply the current
 * trusted scope before exposing records or pagination totals. It carries no
 * synchronization, revision, or replay semantics.
 */
export interface OrganizationDirectoryPort {
    listCustomers(request?: NumberedPageRequest): Promise<NumberedPage<CustomerDirectoryRecord>>;
    listTenants(
        customerId: CustomerId,
        request?: NumberedPageRequest
    ): Promise<NumberedPage<TenantDirectoryRecord>>;
}
