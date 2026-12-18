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

import type { MachinePrincipalAuditEventFactoryPort } from '../../../application/ports/MachinePrincipalAuditEventFactoryPort';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';

/** Maps principal/binding lifecycle outcomes without recording issuer or client-identifier values. */
export class CatalogMachinePrincipalAuditEventFactoryAdapter implements MachinePrincipalAuditEventFactoryPort {
    constructor(private readonly uuidV7: UuidV7Port) {}

    principalCreated(input: Parameters<MachinePrincipalAuditEventFactoryPort['principalCreated']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'machine.principal.created',
            reasonCode: 'completed',
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            subject: { type: 'machine-principal', id: input.servicePrincipalId },
            scope: { customerId: input.customerId },
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    principalCreationDenied(
        input: Parameters<MachinePrincipalAuditEventFactoryPort['principalCreationDenied']>[0]
    ) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'machine.principal.creation_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    principalRetired(input: Parameters<MachinePrincipalAuditEventFactoryPort['principalRetired']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'machine.principal.retired',
            reasonCode: 'completed',
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            subject: { type: 'machine-principal', id: input.servicePrincipalId },
            scope: { customerId: input.customerId },
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    principalRetirementDenied(
        input: Parameters<MachinePrincipalAuditEventFactoryPort['principalRetirementDenied']>[0]
    ) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'machine.principal.retirement_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    bindingCreated(input: Parameters<MachinePrincipalAuditEventFactoryPort['bindingCreated']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'machine.binding.created',
            reasonCode: 'completed',
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            subject: { type: 'machine-binding', id: input.bindingId },
            scope: { customerId: input.customerId },
            machinePrincipalId: input.servicePrincipalId,
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    bindingCreationDenied(
        input: Parameters<MachinePrincipalAuditEventFactoryPort['bindingCreationDenied']>[0]
    ) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'machine.binding.creation_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            machinePrincipalId: input.servicePrincipalId,
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    bindingRetired(input: Parameters<MachinePrincipalAuditEventFactoryPort['bindingRetired']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'machine.binding.retired',
            reasonCode: 'completed',
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            subject: { type: 'machine-binding', id: input.bindingId },
            scope: { customerId: input.customerId },
            machinePrincipalId: input.servicePrincipalId,
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    bindingRetirementDenied(
        input: Parameters<MachinePrincipalAuditEventFactoryPort['bindingRetirementDenied']>[0]
    ) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'machine.binding.retirement_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            machinePrincipalId: input.servicePrincipalId,
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    tokenIssued(input: Parameters<MachinePrincipalAuditEventFactoryPort['tokenIssued']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'machine.token.issued',
            reasonCode: 'completed',
            origin: 'http',
            actor: { kind: 'machine-principal', id: input.principal.servicePrincipalId },
            subject: { type: 'machine-principal', id: input.principal.servicePrincipalId },
            scope: { customerId: input.principal.customerId },
        });
    }

    tokenIssuanceDenied(input: Parameters<MachinePrincipalAuditEventFactoryPort['tokenIssuanceDenied']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'machine.token.issuance_denied',
            reasonCode: input.reasonCode,
            origin: 'http',
            ...(input.principal === undefined
                ? {}
                : {
                      actor: { kind: 'machine-principal', id: input.principal.servicePrincipalId },
                      scope: { customerId: input.principal.customerId },
                  }),
        });
    }
}
