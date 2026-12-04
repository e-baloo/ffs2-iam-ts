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

import type { AuditOutboxPort } from './AuditOutboxPort';
import type { UnitOfWorkPort } from './UnitOfWorkPort';
import type { CustomerId } from '../../domain/identifiers';
import type { CustomerMembership, TenantMembership } from '../../domain/memberships';
import type { TenantKey } from '../../domain/organization';
import type { OrganizationStatus } from '../../domain/organization';

/** Minimal write/read repository available only inside a local IAM transaction. */
export interface MembershipRepositoryPort {
    findUserStatus(userId: string): 'active' | 'suspended' | 'deleted' | undefined;
    findCustomerStatus(customerId: CustomerId): OrganizationStatus | undefined;
    findCustomerMembership(
        userId: string,
        customerId: CustomerId
    ): CustomerMembership<string> | undefined;
    findTenantMembership(userId: string, key: TenantKey): TenantMembership<string> | undefined;
    createCustomerMembership(membership: CustomerMembership<string>, createdAtMs: number): void;
    createTenantMembership(membership: TenantMembership<string>, createdAtMs: number): void;
}

/** Transaction-scoped application services available to write use cases. */
export interface IamTransactionPort {
    readonly auditOutbox: AuditOutboxPort;
    readonly memberships: MembershipRepositoryPort;
}

export interface IamUnitOfWorkPort extends UnitOfWorkPort<IamTransactionPort> {}
