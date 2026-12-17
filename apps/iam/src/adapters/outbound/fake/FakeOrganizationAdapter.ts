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

import type {
    CustomerDirectoryRecord,
    NumberedPage,
    NumberedPageRequest,
    OrganizationDirectoryPort,
    TenantDirectoryRecord,
} from '../../../application/ports/OrganizationDirectoryPort';
import { parseCustomerId, parseTenantId, type CustomerId } from '../../../domain/identifiers';

/** Test-only replacement records; the default V1 directory remains fixed below. */
export type FakeOrganizationDataset = {
    readonly customers: readonly CustomerDirectoryRecord[];
    readonly tenants: readonly TenantDirectoryRecord[];
};

/**
 * Source revision of the default dataset below, applied as-is by the opt-in startup bootstrap. Any change to the
 * default records must come with a higher number, otherwise the bootstrap treats the new data as already applied.
 */
export const FAKE_ORGANIZATION_SNAPSHOT_REVISION = 1;

const DEFAULT_DATASET: FakeOrganizationDataset = Object.freeze({
    customers: Object.freeze([
        Object.freeze({ id: parseCustomerId('1000000001'), label: 'Customer Alpha', status: 'active' as const }),
        Object.freeze({ id: parseCustomerId('1000000002'), label: 'Customer Beta', status: 'active' as const }),
    ]),
    tenants: Object.freeze([
        Object.freeze({
            customer_id: parseCustomerId('1000000001'),
            slug: parseTenantId('paris'),
            label: 'Paris',
            status: 'active' as const,
        }),
        Object.freeze({
            customer_id: parseCustomerId('1000000001'),
            slug: parseTenantId('lyon'),
            label: 'Lyon',
            status: 'active' as const,
        }),
        Object.freeze({
            customer_id: parseCustomerId('1000000002'),
            slug: parseTenantId('paris'),
            label: 'Paris',
            status: 'active' as const,
        }),
        Object.freeze({
            customer_id: parseCustomerId('1000000002'),
            slug: parseTenantId('marseille'),
            label: 'Marseille',
            status: 'active' as const,
        }),
    ]),
});

const DEFAULT_PAGE = 1;
const DEFAULT_PAGE_SIZE = 25;
const MIN_PAGE_SIZE = 10;
const MAX_PAGE_SIZE = 100;

/**
 * Deterministic, in-memory V1 Organization substitute. It has no writes,
 * persistence, authorization decisions, revisions, synchronization, or replay
 * behavior; use only behind trusted application flows.
 */
export class FakeOrganizationAdapter implements OrganizationDirectoryPort {
    private readonly customers: readonly CustomerDirectoryRecord[];
    private readonly tenants: readonly TenantDirectoryRecord[];

    /** A custom dataset is intended for isolated paging tests, not runtime configuration. */
    constructor(dataset: FakeOrganizationDataset = DEFAULT_DATASET) {
        this.customers = Object.freeze(
            [...dataset.customers]
                .map(customer => Object.freeze({ ...customer }))
                .sort((left, right) => compareStrings(left.id, right.id))
        );
        this.tenants = Object.freeze(
            [...dataset.tenants]
                .map(tenant => Object.freeze({ ...tenant }))
                .sort((left, right) =>
                    compareStrings(left.customer_id, right.customer_id) || compareStrings(left.slug, right.slug)
                )
        );
    }

    async listCustomers(request?: NumberedPageRequest): Promise<NumberedPage<CustomerDirectoryRecord>> {
        return createPage(this.customers, request);
    }

    async listTenants(
        customerId: CustomerId,
        request?: NumberedPageRequest
    ): Promise<NumberedPage<TenantDirectoryRecord>> {
        return createPage(
            this.tenants.filter(tenant => tenant.customer_id === customerId),
            request
        );
    }
}

const createPage = <TItem>(items: readonly TItem[], request?: NumberedPageRequest): NumberedPage<TItem> => {
    const page = request?.page ?? DEFAULT_PAGE;
    const pageSize = request?.page_size ?? DEFAULT_PAGE_SIZE;

    if (!Number.isSafeInteger(page) || page < 1) {
        throw new RangeError('Page must be a positive safe integer.');
    }

    if (!Number.isSafeInteger(pageSize) || pageSize < MIN_PAGE_SIZE || pageSize > MAX_PAGE_SIZE) {
        throw new RangeError(`Page size must be an integer from ${MIN_PAGE_SIZE} to ${MAX_PAGE_SIZE}.`);
    }

    const offset = (page - 1) * pageSize;
    const endOffset = offset + pageSize;

    if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(endOffset)) {
        throw new RangeError('Page range exceeds the safe integer range.');
    }

    const totalItems = items.length;
    const totalPages = Math.ceil(totalItems / pageSize);

    return Object.freeze({
        items: Object.freeze(items.slice(offset, endOffset)),
        pagination: Object.freeze({ page, page_size: pageSize, total_items: totalItems, total_pages: totalPages }),
    });
};

const compareStrings = (left: string, right: string): number => (left < right ? -1 : left > right ? 1 : 0);
