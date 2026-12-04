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

import type { CustomerId } from '../identifiers';
import {
    isTenantLifecycleAvailable,
    sameTenantKey,
    type CustomerLifecycle,
    type TenantKey,
    type TenantLifecycle,
} from '../organization';

/** Customer membership has the approved active/suspended lifecycle. */
export type CustomerMembershipStatus = 'active' | 'suspended';

/** A user's explicit membership in one customer; user ID format is owned elsewhere. */
export interface CustomerMembership<TUserId> {
    readonly userId: TUserId;
    readonly customerId: CustomerId;
    readonly status: CustomerMembershipStatus;
}

/** A user's explicit relationship to a customer-scoped tenant. */
export interface TenantMembership<TUserId> {
    readonly userId: TUserId;
    readonly key: TenantKey;
}

export const createCustomerMembership = <TUserId>(
    userId: TUserId,
    customerId: CustomerId,
    status: CustomerMembershipStatus
): CustomerMembership<TUserId> => Object.freeze({ userId, customerId, status });

export const createTenantMembership = <TUserId>(
    userId: TUserId,
    key: TenantKey
): TenantMembership<TUserId> => Object.freeze({ userId, key });

/**
 * Checks only the approved membership and organization-lifecycle preconditions
 * for a tenant membership. It does not evaluate roles or grant authorization.
 */
export const isTenantMembershipAvailable = <TUserId>(
    customerMembership: CustomerMembership<TUserId>,
    tenantMembership: TenantMembership<TUserId>,
    customer: CustomerLifecycle,
    tenant: TenantLifecycle
): boolean =>
    customerMembership.userId === tenantMembership.userId &&
    customerMembership.customerId === tenantMembership.key.customerId &&
    customerMembership.customerId === customer.customerId &&
    customerMembership.status === 'active' &&
    sameTenantKey(tenantMembership.key, tenant.key) &&
    isTenantLifecycleAvailable(customer, tenant);
