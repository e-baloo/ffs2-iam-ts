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

export type OrganizationAuditEntity = 'customer' | 'tenant';
export type OrganizationAuditStatus = 'active' | 'suspended' | 'deleted';
export type OrganizationApplicationRejectionReason = 'parent-unavailable' | 'quarantine-full' | 'schema-rejected';

type Target = Readonly<{
    entity: OrganizationAuditEntity;
    customerId: string;
    /** Required for a tenant, absent for a customer. */
    tenantId?: string;
}>;

type Common = Readonly<{
    occurredAtMs: number;
    /** The source event id, kept only as the correlation id; never trusted as an identity. */
    correlationId?: string;
}>;

export type OrganizationStatusAppliedAuditInput = Target &
    Common &
    Readonly<{ resultingStatus: OrganizationAuditStatus; sourceRevision: number }>;

/** The target is omitted when the rejected event did not identify one. No label or display data is ever audited. */
export type OrganizationRejectionAuditInput = Common &
    Readonly<{ target?: Target; reasonCode: OrganizationApplicationRejectionReason }>;

/** The actor is always the system consumer and the origin `organization-consumer`; neither comes from the event. */
export type OrganizationAuditEventFactoryPort = {
    statusApplied(input: OrganizationStatusAppliedAuditInput): AuditEvent;
    applicationRejected(input: OrganizationRejectionAuditInput): AuditEvent;
};
