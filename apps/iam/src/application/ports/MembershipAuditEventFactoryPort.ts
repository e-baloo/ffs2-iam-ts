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

export type MembershipLabelDenialReason = 'membership-not-found';
export type MembershipStatusDenialReason = 'membership-not-found' | 'last-administrator';

export type MembershipAuditContext = {
    readonly origin: AuditOrigin;
    readonly actor?: AuditEvent['actor'];
    readonly correlationId?: string;
    readonly coordinationId?: UuidV7;
};

export type CustomerMembershipAuditInput = {
    readonly userId: string;
    readonly customerId: CustomerId;
    readonly occurredAtMs: number;
    readonly context: MembershipAuditContext;
};

export type TenantMembershipAuditInput = CustomerMembershipAuditInput & {
    readonly tenantId: TenantId;
};

/** Supplies contract-approved identifiers/action/reason conventions outside membership domain logic. */
export type MembershipAuditEventFactoryPort = {
    membershipCreated(input: CustomerMembershipAuditInput & { readonly membership: CustomerMembership<string> }): AuditEvent;
    membershipDenied(input: CustomerMembershipAuditInput & { readonly reasonCode: CustomerMembershipDenialReason }): AuditEvent;
    /** The label value, before or after, is never part of the event: only that this membership's label changed. */
    membershipLabelChanged(input: CustomerMembershipAuditInput): AuditEvent;
    membershipLabelChangeDenied(
        input: CustomerMembershipAuditInput & { readonly reasonCode: MembershipLabelDenialReason }
    ): AuditEvent;
    /** The status is the action itself; no other field is recorded. */
    membershipSuspended(input: CustomerMembershipAuditInput): AuditEvent;
    membershipReactivated(input: CustomerMembershipAuditInput): AuditEvent;
    membershipStatusChangeDenied(
        input: CustomerMembershipAuditInput & { readonly reasonCode: MembershipStatusDenialReason }
    ): AuditEvent;
    tenantMembershipCreated(
        input: TenantMembershipAuditInput & { readonly membership: TenantMembership<string> }
    ): AuditEvent;
    tenantMembershipDenied(input: TenantMembershipAuditInput & { readonly reasonCode: TenantMembershipDenialReason }): AuditEvent;
};
