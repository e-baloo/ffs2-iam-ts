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

import type {
    OrganizationAuditEventFactoryPort,
    OrganizationRejectionAuditInput,
    OrganizationStatusAppliedAuditInput,
} from '../../../application/ports/OrganizationAuditEventFactoryPort';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';

const CONSUMER_ACTOR = Object.freeze({ kind: 'system' as const, id: 'organization-consumer' });

/** Maps Organization status applications to the approved redacted audit catalog (docs/16 §7). */
export class CatalogOrganizationAuditEventFactoryAdapter implements OrganizationAuditEventFactoryPort {
    constructor(private readonly uuidV7: UuidV7Port) {}

    statusApplied(input: OrganizationStatusAppliedAuditInput) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: `organization.${input.entity}.status_applied`,
            reasonCode: 'completed',
            origin: 'organization-consumer',
            actor: CONSUMER_ACTOR,
            ...entityReference(input),
            resultingStatus: input.resultingStatus,
            sourceRevision: input.sourceRevision,
            ...(input.correlationId === undefined ? {} : { correlationId: input.correlationId }),
        });
    }

    applicationRejected(input: OrganizationRejectionAuditInput) {
        // Without a resolved target the event cannot say whether a customer or a tenant was meant: it is a customer-family
        // rejection only when it is a schema rejection, the one reason common to both families.
        const entity = input.target?.entity ?? 'customer';

        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: `organization.${entity}.status_application_rejected`,
            reasonCode: input.reasonCode,
            origin: 'organization-consumer',
            actor: CONSUMER_ACTOR,
            ...(input.target === undefined ? {} : entityReference(input.target)),
            ...(input.correlationId === undefined ? {} : { correlationId: input.correlationId }),
        });
    }
}

const entityReference = (target: { entity: 'customer' | 'tenant'; customerId: string; tenantId?: string }) =>
    target.entity === 'customer'
        ? { subject: { type: 'customer', id: target.customerId }, scope: { customerId: target.customerId } }
        : {
              subject: { type: 'tenant', id: target.tenantId! },
              scope: { customerId: target.customerId, tenantId: target.tenantId! },
          };
