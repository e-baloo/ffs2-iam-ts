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

import type { AuditEvent, AuditOrigin } from './AuditOutboxPort';
import type { CustomerId, TenantId } from '../../domain/identifiers';
import type { CustomerMembership, TenantMembership } from '../../domain/memberships';
import type { UuidV7 } from '../../types/UuidV7';

export type CustomerMembershipDenialReason =
    | 'user-unavailable'
    | 'customer-unavailable'
    | 'membership-already-exists'
    | 'invalid-command';
export type TenantMembershipDenialReason =
    | 'user-unavailable'
    | 'customer-unavailable'
    | 'customer-membership-unavailable'
    | 'tenant-unavailable'
    | 'tenant-membership-already-exists'
    | 'invalid-command';

export interface MembershipAuditContext {
    readonly origin: AuditOrigin;
    readonly actor?: AuditEvent['actor'];
    readonly correlationId?: string;
    readonly coordinationId?: UuidV7;
}

export interface CustomerMembershipAuditInput {
    readonly userId: string;
    readonly customerId: CustomerId;
    readonly occurredAtMs: number;
    readonly context: MembershipAuditContext;
}

export interface TenantMembershipAuditInput extends CustomerMembershipAuditInput {
    readonly tenantId: TenantId;
}

/** Supplies contract-approved identifiers/action/reason conventions outside membership domain logic. */
export interface MembershipAuditEventFactoryPort {
    membershipCreated(input: CustomerMembershipAuditInput & { readonly membership: CustomerMembership<string> }): AuditEvent;
    membershipDenied(input: CustomerMembershipAuditInput & { readonly reasonCode: CustomerMembershipDenialReason }): AuditEvent;
    tenantMembershipCreated(
        input: TenantMembershipAuditInput & { readonly membership: TenantMembership<string> }
    ): AuditEvent;
    tenantMembershipDenied(input: TenantMembershipAuditInput & { readonly reasonCode: TenantMembershipDenialReason }): AuditEvent;
}
