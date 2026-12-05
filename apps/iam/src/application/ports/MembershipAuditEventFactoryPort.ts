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

import type { AuditEvent } from './AuditOutboxPort';
import type { CustomerId, TenantId } from '../../domain/identifiers';
import type { CustomerMembership, TenantMembership } from '../../domain/memberships';

export interface MembershipAuditContext {
    readonly origin: string;
    readonly actor?: AuditEvent['actor'];
    readonly correlationId?: string;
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
    membershipDenied(input: CustomerMembershipAuditInput & { readonly reasonCode: string }): AuditEvent;
    tenantMembershipCreated(
        input: TenantMembershipAuditInput & { readonly membership: TenantMembership<string> }
    ): AuditEvent;
    tenantMembershipDenied(input: TenantMembershipAuditInput & { readonly reasonCode: string }): AuditEvent;
}
