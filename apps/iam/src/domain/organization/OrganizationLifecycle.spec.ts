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
import { parseCustomerId, parseTenantId } from '../identifiers';
import {
    createCustomerLifecycle,
    createTenantKey,
    createTenantLifecycle,
    isTenantLifecycleAvailable,
    sameTenantKey,
} from './OrganizationLifecycle';

const customerAlpha = parseCustomerId('1000000001');
const customerBeta = parseCustomerId('1000000002');
const paris = parseTenantId('paris');

describe('customer-scoped tenant identity', () => {
    it('treats the same tenant slug under different customers as different identities', () => {
        const alphaParis = createTenantKey(customerAlpha, paris);
        const betaParis = createTenantKey(customerBeta, paris);

        expect(sameTenantKey(alphaParis, createTenantKey(customerAlpha, paris))).toBe(true);
        expect(sameTenantKey(alphaParis, betaParis)).toBe(false);
        expect(Object.isFrozen(alphaParis)).toBe(true);
    });
});

describe('organization lifecycle availability', () => {
    it('allows lifecycle availability only when both parent and child are active and correctly related', () => {
        const customer = createCustomerLifecycle(customerAlpha, 'active');
        const tenant = createTenantLifecycle(createTenantKey(customerAlpha, paris), 'active');

        expect(isTenantLifecycleAvailable(customer, tenant)).toBe(true);
        expect(
            isTenantLifecycleAvailable(
                createCustomerLifecycle(customerBeta, 'active'),
                tenant
            )
        ).toBe(false);
        expect(
            isTenantLifecycleAvailable(
                createCustomerLifecycle(customerAlpha, 'suspended'),
                tenant
            )
        ).toBe(false);
        expect(
            isTenantLifecycleAvailable(
                customer,
                createTenantLifecycle(createTenantKey(customerAlpha, paris), 'suspended')
            )
        ).toBe(false);
        expect(
            isTenantLifecycleAvailable(
                createCustomerLifecycle(customerAlpha, 'deleted'),
                tenant
            )
        ).toBe(false);
        expect(
            isTenantLifecycleAvailable(
                customer,
                createTenantLifecycle(createTenantKey(customerAlpha, paris), 'deleted')
            )
        ).toBe(false);
    });
});
