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
} from '../organization';
import {
    createCustomerMembership,
    createTenantMembership,
    isTenantMembershipAvailable,
} from './Membership';

const customerAlpha = parseCustomerId('1000000001');
const customerBeta = parseCustomerId('1000000002');
const paris = parseTenantId('paris');
const lyon = parseTenantId('lyon');

describe('customer and tenant membership invariants', () => {
    it('accepts a tenant relationship only for the same user and active matching customer membership', () => {
        const customer = createCustomerLifecycle(customerAlpha, 'active');
        const key = createTenantKey(customerAlpha, paris);
        const tenant = createTenantLifecycle(key, 'active');
        const customerMembership = createCustomerMembership('user-1', customerAlpha, 'active');
        const tenantMembership = createTenantMembership('user-1', key);

        expect(isTenantMembershipAvailable(customerMembership, tenantMembership, customer, tenant)).toBe(true);
        expect(Object.isFrozen(customerMembership)).toBe(true);
        expect(Object.isFrozen(tenantMembership)).toBe(true);
    });

    it('rejects suspended, cross-user, cross-customer, or mismatched tenant relations', () => {
        const customer = createCustomerLifecycle(customerAlpha, 'active');
        const key = createTenantKey(customerAlpha, paris);
        const tenant = createTenantLifecycle(key, 'active');
        const activeMembership = createCustomerMembership('user-1', customerAlpha, 'active');
        const tenantMembership = createTenantMembership('user-1', key);

        expect(
            isTenantMembershipAvailable(
                createCustomerMembership('user-1', customerAlpha, 'suspended'),
                tenantMembership,
                customer,
                tenant
            )
        ).toBe(false);
        expect(
            isTenantMembershipAvailable(
                activeMembership,
                createTenantMembership('user-2', key),
                customer,
                tenant
            )
        ).toBe(false);
        expect(
            isTenantMembershipAvailable(
                createCustomerMembership('user-1', customerBeta, 'active'),
                tenantMembership,
                customer,
                tenant
            )
        ).toBe(false);
        expect(
            isTenantMembershipAvailable(
                activeMembership,
                createTenantMembership('user-1', createTenantKey(customerAlpha, lyon)),
                customer,
                tenant
            )
        ).toBe(false);
    });

    it('rejects a tenant when its projection or parent customer is not active', () => {
        const key = createTenantKey(customerAlpha, paris);
        const customerMembership = createCustomerMembership('user-1', customerAlpha, 'active');
        const tenantMembership = createTenantMembership('user-1', key);

        expect(
            isTenantMembershipAvailable(
                customerMembership,
                tenantMembership,
                createCustomerLifecycle(customerAlpha, 'suspended'),
                createTenantLifecycle(key, 'active')
            )
        ).toBe(false);
        expect(
            isTenantMembershipAvailable(
                customerMembership,
                tenantMembership,
                createCustomerLifecycle(customerAlpha, 'active'),
                createTenantLifecycle(key, 'deleted')
            )
        ).toBe(false);
    });

    it('satisfies the membership and lifecycle predicate across the finite composite-identity state space', () => {
        const users = ['user-1', 'user-2'] as const;
        const customers = [customerAlpha, customerBeta] as const;
        const tenants = [paris, lyon] as const;
        const membershipStatuses = ['active', 'suspended'] as const;
        const organizationStatuses = ['active', 'suspended', 'deleted'] as const;
        let combinations = 0;

        for (const membershipUserId of users) {
            for (const tenantMembershipUserId of users) {
                for (const membershipCustomerId of customers) {
                    for (const projectedCustomerId of customers) {
                        for (const membershipStatus of membershipStatuses) {
                            for (const tenantMembershipCustomerId of customers) {
                                for (const tenantMembershipTenantId of tenants) {
                                    for (const tenantProjectionCustomerId of customers) {
                                        for (const tenantProjectionTenantId of tenants) {
                                            for (const customerStatus of organizationStatuses) {
                                                for (const tenantStatus of organizationStatuses) {
                                                    const tenantMembershipKey = createTenantKey(
                                                        tenantMembershipCustomerId,
                                                        tenantMembershipTenantId
                                                    );
                                                    const tenantProjectionKey = createTenantKey(
                                                        tenantProjectionCustomerId,
                                                        tenantProjectionTenantId
                                                    );
                                                    const customerMembership = createCustomerMembership(
                                                        membershipUserId,
                                                        membershipCustomerId,
                                                        membershipStatus
                                                    );
                                                    const tenantMembership = createTenantMembership(
                                                        tenantMembershipUserId,
                                                        tenantMembershipKey
                                                    );
                                                    const customer = createCustomerLifecycle(
                                                        projectedCustomerId,
                                                        customerStatus
                                                    );
                                                    const tenant = createTenantLifecycle(
                                                        tenantProjectionKey,
                                                        tenantStatus
                                                    );

                                                    const expected =
                                                        customerMembership.userId === tenantMembership.userId &&
                                                        customerMembership.customerId ===
                                                            tenantMembership.key.customerId &&
                                                        customerMembership.customerId === customer.customerId &&
                                                        customerMembership.status === 'active' &&
                                                        tenantMembership.key.customerId === tenant.key.customerId &&
                                                        tenantMembership.key.tenantId === tenant.key.tenantId &&
                                                        customer.status === 'active' &&
                                                        tenant.status === 'active';

                                                    expect(
                                                        isTenantMembershipAvailable(
                                                            customerMembership,
                                                            tenantMembership,
                                                            customer,
                                                            tenant
                                                        )
                                                    ).toBe(expected);
                                                    combinations += 1;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        expect(combinations).toBe(4_608);
    });
});
