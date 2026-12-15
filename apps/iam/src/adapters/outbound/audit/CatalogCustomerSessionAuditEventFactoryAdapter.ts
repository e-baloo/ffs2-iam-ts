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

import type { CustomerSessionAuditEventFactoryPort } from '../../../application/ports/CustomerSessionAuditEventFactoryPort';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';

/** Maps customer-session lifecycle outcomes without recording session credentials or IDs. */
export class CatalogCustomerSessionAuditEventFactoryAdapter implements CustomerSessionAuditEventFactoryPort {
    constructor(private readonly uuidV7: UuidV7Port) {}

    customerSessionCreated(input: Parameters<CustomerSessionAuditEventFactoryPort['customerSessionCreated']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'session.customer.created',
            reasonCode: 'completed',
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            subject: { type: 'customer-session', id: input.userId },
            scope: { customerId: input.customerId },
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    customerSessionCreationDenied(
        input: Parameters<CustomerSessionAuditEventFactoryPort['customerSessionCreationDenied']>[0]
    ) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'session.customer.creation_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            subject: { type: 'customer-session', id: input.userId },
            scope: { customerId: input.customerId },
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    customerSessionRevoked(input: Parameters<CustomerSessionAuditEventFactoryPort['customerSessionRevoked']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'session.customer.revoked',
            reasonCode: 'completed',
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            subject: { type: 'customer-session', id: input.userId },
            scope: { customerId: input.customerId },
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    customerSessionRevocationDenied(
        input: Parameters<CustomerSessionAuditEventFactoryPort['customerSessionRevocationDenied']>[0]
    ) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'session.customer.revocation_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    customerSessionLoggedOut(input: Parameters<CustomerSessionAuditEventFactoryPort['customerSessionLoggedOut']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'session.customer.logout',
            reasonCode: 'completed',
            origin: input.context.origin,
            actor: { kind: 'user', id: input.userId },
            subject: { type: 'customer-session', id: input.userId },
            scope: { customerId: input.customerId },
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    customerSessionLogoutDenied(
        input: Parameters<CustomerSessionAuditEventFactoryPort['customerSessionLogoutDenied']>[0]
    ) {
        const knownUser = input.userId !== undefined;

        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'session.customer.logout_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(knownUser ? { actor: { kind: 'user' as const, id: input.userId! } } : {}),
            ...(knownUser ? { subject: { type: 'customer-session', id: input.userId! } } : {}),
            ...(knownUser && input.customerId !== undefined ? { scope: { customerId: input.customerId } } : {}),
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    customerSessionSwitched(input: Parameters<CustomerSessionAuditEventFactoryPort['customerSessionSwitched']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'session.customer.switched',
            reasonCode: 'completed',
            origin: input.context.origin,
            actor: { kind: 'user', id: input.userId },
            subject: { type: 'customer-session', id: input.userId },
            scope: { customerId: input.targetCustomerId },
            previousCustomerId: input.previousCustomerId,
            targetCustomerId: input.targetCustomerId,
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    customerSessionSwitchDenied(
        input: Parameters<CustomerSessionAuditEventFactoryPort['customerSessionSwitchDenied']>[0]
    ) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'session.customer.switch_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.userId === undefined
                ? { actor: { kind: 'system' as const, id: 'iam' } }
                : {
                      actor: { kind: 'user' as const, id: input.userId },
                      subject: { type: 'customer-session' as const, id: input.userId },
                  }),
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    refreshCredentialReplayDetected(
        input: Parameters<CustomerSessionAuditEventFactoryPort['refreshCredentialReplayDetected']>[0]
    ) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'session.refresh.replay_detected',
            reasonCode: 'refresh-credential-reuse',
            origin: input.context.origin,
            actor: { kind: 'system', id: 'iam' },
            subject: { type: 'user', id: input.userId },
            scope: { customerId: input.customerId },
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }
}
