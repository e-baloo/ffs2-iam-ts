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

import { describe, expect, it } from 'vitest';
import { parseCustomerId, parseTenantId } from '../../../domain/identifiers';
import { FakeOrganizationAdapter, type FakeOrganizationDataset } from './FakeOrganizationAdapter';

describe('FakeOrganizationAdapter', () => {
    it('serves the approved immutable V1 customers in stable identifier order', async () => {
        const adapter = new FakeOrganizationAdapter();
        const page = await adapter.listCustomers();

        expect(page).toEqual({
            items: [
                { id: '1000000001', label: 'Customer Alpha', status: 'active' },
                { id: '1000000002', label: 'Customer Beta', status: 'active' },
            ],
            pagination: { page: 1, page_size: 25, total_items: 2, total_pages: 1 },
        });
        expect(Object.isFrozen(page)).toBe(true);
        expect(Object.isFrozen(page.items)).toBe(true);
        expect(Object.isFrozen(page.items[0])).toBe(true);
    });

    it('lists only the selected customer’s tenants using the composite identity and stable order', async () => {
        const adapter = new FakeOrganizationAdapter();

        await expect(adapter.listTenants(parseCustomerId('1000000001'))).resolves.toEqual({
            items: [
                { customer_id: '1000000001', slug: 'lyon', label: 'Lyon', status: 'active' },
                { customer_id: '1000000001', slug: 'paris', label: 'Paris', status: 'active' },
            ],
            pagination: { page: 1, page_size: 25, total_items: 2, total_pages: 1 },
        });
        await expect(adapter.listTenants(parseCustomerId('1000000002'))).resolves.toMatchObject({
            items: [
                { customer_id: '1000000002', slug: 'marseille', label: 'Marseille' },
                { customer_id: '1000000002', slug: 'paris', label: 'Paris' },
            ],
            pagination: { total_items: 2, total_pages: 1 },
        });
    });

    it('uses the approved page defaults, echoes valid out-of-range requests, and reports empty totals', async () => {
        const adapter = new FakeOrganizationAdapter();

        await expect(adapter.listCustomers({ page: 2, page_size: 10 })).resolves.toEqual({
            items: [],
            pagination: { page: 2, page_size: 10, total_items: 2, total_pages: 1 },
        });
        await expect(adapter.listCustomers({ page: 1, page_size: 100 })).resolves.toMatchObject({
            pagination: { page: 1, page_size: 100, total_items: 2, total_pages: 1 },
        });

        const emptyAdapter = new FakeOrganizationAdapter({ customers: [], tenants: [] });

        await expect(emptyAdapter.listCustomers({ page: 3, page_size: 10 })).resolves.toEqual({
            items: [],
            pagination: { page: 3, page_size: 10, total_items: 0, total_pages: 0 },
        });
    });

    it('pages injected test fixtures with a stable full-set count and no default-data changes', async () => {
        const customers = Array.from({ length: 11 }, (_, index) => ({
            id: parseCustomerId(String(1_000_000_100 + index)),
            label: `Fixture ${index}`,
            status: 'active' as const,
        }));
        const dataset: FakeOrganizationDataset = { customers: [...customers].reverse(), tenants: [] };
        const injected = new FakeOrganizationAdapter(dataset);

        await expect(injected.listCustomers({ page: 1, page_size: 10 })).resolves.toMatchObject({
            items: customers.slice(0, 10),
            pagination: { page: 1, page_size: 10, total_items: 11, total_pages: 2 },
        });
        await expect(injected.listCustomers({ page: 2, page_size: 10 })).resolves.toMatchObject({
            items: customers.slice(10),
            pagination: { page: 2, page_size: 10, total_items: 11, total_pages: 2 },
        });
        await expect(new FakeOrganizationAdapter().listCustomers()).resolves.toMatchObject({
            pagination: { total_items: 2 },
        });
    });

    it.each([
        [{ page: 0 }, 'Page must be a positive safe integer.'],
        [{ page: 1.5 }, 'Page must be a positive safe integer.'],
        [{ page: Number.MAX_SAFE_INTEGER, page_size: 100 }, 'Page range exceeds the safe integer range.'],
        [{ page: 90_071_992_547_410, page_size: 100 }, 'Page range exceeds the safe integer range.'],
        [{ page_size: 1 }, 'Page size must be an integer from 10 to 100.'],
        [{ page_size: 101 }, 'Page size must be an integer from 10 to 100.'],
    ])('rejects invalid numbered-page request %o', async (request, message) => {
        await expect(new FakeOrganizationAdapter().listCustomers(request)).rejects.toThrow(message);
    });

    it('distinguishes identical tenant slugs by customer and never returns another customer’s record', async () => {
        const adapter = new FakeOrganizationAdapter();

        const alpha = await adapter.listTenants(parseCustomerId('1000000001'));
        const beta = await adapter.listTenants(parseCustomerId('1000000002'));

        expect(alpha.items.find(tenant => tenant.slug === parseTenantId('paris'))?.customer_id).toBe('1000000001');
        expect(beta.items.find(tenant => tenant.slug === parseTenantId('paris'))?.customer_id).toBe('1000000002');
    });
});
