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

import type { CustomerId, TenantId } from '../identifiers';

declare const tenantKeyBrand: unique symbol;

/** Composite tenant identity; a tenant slug is unique only within its customer. */
export type TenantKey = Readonly<{
    customerId: CustomerId;
    tenantId: TenantId;
    readonly [tenantKeyBrand]: true;
}>;

/** Creates the canonical composite identity from already-validated identifiers. */
export const createTenantKey = (customerId: CustomerId, tenantId: TenantId): TenantKey =>
    Object.freeze({ customerId, tenantId }) as TenantKey;

/** Compares both parts of the composite identity; equal slugs may belong to different customers. */
export const sameTenantKey = (left: TenantKey, right: TenantKey): boolean =>
    left.customerId === right.customerId && left.tenantId === right.tenantId;

/** Organization-projection lifecycle values; unknown wire values must be rejected at the boundary. */
export type OrganizationStatus = 'active' | 'suspended' | 'deleted';

/** Customer lifecycle facts needed to determine whether child tenants are blocked. */
export interface CustomerLifecycle {
    readonly customerId: CustomerId;
    readonly status: OrganizationStatus;
}

/** Tenant lifecycle facts keyed by the complete, customer-scoped identity. */
export interface TenantLifecycle {
    readonly key: TenantKey;
    readonly status: OrganizationStatus;
}

export const createCustomerLifecycle = (
    customerId: CustomerId,
    status: OrganizationStatus
): CustomerLifecycle => Object.freeze({ customerId, status });

export const createTenantLifecycle = (key: TenantKey, status: OrganizationStatus): TenantLifecycle =>
    Object.freeze({ key, status });

/**
 * Reports projection lifecycle availability only. It does not evaluate membership,
 * role assignments, authentication, session validity, or authorization.
 */
export const isTenantLifecycleAvailable = (
    customer: CustomerLifecycle,
    tenant: TenantLifecycle
): boolean =>
    customer.customerId === tenant.key.customerId &&
    customer.status === 'active' &&
    tenant.status === 'active';
