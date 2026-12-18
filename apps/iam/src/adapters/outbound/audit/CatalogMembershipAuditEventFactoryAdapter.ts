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

import type { MembershipAuditEventFactoryPort } from '../../../application/ports/MembershipAuditEventFactoryPort';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';

/** Maps customer and tenant membership outcomes to the approved audit catalog. */
export class CatalogMembershipAuditEventFactoryAdapter implements MembershipAuditEventFactoryPort {
    constructor(private readonly uuidV7: UuidV7Port) {}

    membershipCreated(input: Parameters<MembershipAuditEventFactoryPort['membershipCreated']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'membership.customer.created',
            reasonCode: 'completed',
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            subject: { type: 'customer-membership', id: `${input.userId}:${input.customerId}` },
            scope: { customerId: input.customerId },
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    membershipDenied(input: Parameters<MembershipAuditEventFactoryPort['membershipDenied']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'membership.customer.creation_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            ...(input.userId === undefined || input.customerId === undefined
                ? {}
                : {
                      subject: { type: 'customer-membership', id: `${input.userId}:${input.customerId}` },
                      scope: { customerId: input.customerId },
                  }),
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    membershipLabelChanged(input: Parameters<MembershipAuditEventFactoryPort['membershipLabelChanged']>[0]) {
        return this.labelEvent(input, 'membership.customer.label_changed', 'completed');
    }

    membershipLabelChangeDenied(input: Parameters<MembershipAuditEventFactoryPort['membershipLabelChangeDenied']>[0]) {
        return this.labelEvent(input, 'membership.customer.label_change_denied', input.reasonCode);
    }

    membershipSuspended(input: Parameters<MembershipAuditEventFactoryPort['membershipSuspended']>[0]) {
        return this.labelEvent(input, 'membership.customer.suspended', 'completed');
    }

    membershipReactivated(input: Parameters<MembershipAuditEventFactoryPort['membershipReactivated']>[0]) {
        return this.labelEvent(input, 'membership.customer.reactivated', 'completed');
    }

    membershipStatusChangeDenied(input: Parameters<MembershipAuditEventFactoryPort['membershipStatusChangeDenied']>[0]) {
        return this.labelEvent(input, 'membership.customer.status_change_denied', input.reasonCode);
    }

    private labelEvent(
        input: Parameters<MembershipAuditEventFactoryPort['membershipLabelChanged']>[0],
        action: string,
        reasonCode: string
    ) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action,
            reasonCode,
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            subject: { type: 'customer-membership', id: `${input.userId}:${input.customerId}` },
            scope: { customerId: input.customerId },
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    tenantMembershipCreated(input: Parameters<MembershipAuditEventFactoryPort['tenantMembershipCreated']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'membership.tenant.created',
            reasonCode: 'completed',
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            subject: {
                type: 'tenant-membership',
                id: `${input.userId}:${input.customerId}:${input.tenantId}`,
            },
            scope: { customerId: input.customerId, tenantId: input.tenantId },
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    tenantMembershipDenied(input: Parameters<MembershipAuditEventFactoryPort['tenantMembershipDenied']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'membership.tenant.creation_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            ...(input.userId === undefined || input.customerId === undefined || input.tenantId === undefined
                ? {}
                : {
                      subject: {
                          type: 'tenant-membership',
                          id: `${input.userId}:${input.customerId}:${input.tenantId}`,
                      },
                      scope: { customerId: input.customerId, tenantId: input.tenantId },
                  }),
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }
}
