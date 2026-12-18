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

import { parseCustomerId, type CustomerId } from '../../../domain/identifiers';
import type {
    CustomerSelectionAuditEventFactoryPort,
    CustomerSelectionContextAuditInput,
    CustomerSelectionContextCreationDenialAuditInput,
    CustomerSelectionContextDenialAuditInput,
} from '../../../application/ports/CustomerSelectionAuditEventFactoryPort';
import { parseUuidV7 } from '../../../types/UuidV7';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';

const SYSTEM_ACTOR = Object.freeze({ kind: 'system' as const, id: 'iam' });

/** Creates only the approved, redacted customer-selection audit family. */
export class CatalogCustomerSelectionAuditEventFactoryAdapter implements CustomerSelectionAuditEventFactoryPort {
    constructor(private readonly uuidV7: UuidV7Port) {}

    contextCreated(input: CustomerSelectionContextAuditInput) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authentication.customer_selection.context_created',
            reasonCode: 'completed',
            origin: input.context.origin,
            actor: userActor(input.userId),
            subject: contextSubject(input.contextId),
            ...auditCorrelation(input),
        });
    }

    contextCreationDenied(input: CustomerSelectionContextCreationDenialAuditInput) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authentication.customer_selection.context_creation_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            actor: input.userId === undefined ? SYSTEM_ACTOR : userActor(input.userId),
            ...auditCorrelation(input),
        });
    }

    listDenied(
        input: Parameters<CustomerSelectionAuditEventFactoryPort['listDenied']>[0]
    ) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authentication.customer_selection.list_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            actor: SYSTEM_ACTOR,
            ...auditCorrelation(input),
        });
    }

    loginDenied(input: Parameters<CustomerSelectionAuditEventFactoryPort['loginDenied']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authentication.customer_selection.login_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            actor: userActor(input.userId),
            subject: { type: 'user', id: input.userId },
            ...auditCorrelation(input),
        });
    }

    loginRefused(input: Parameters<CustomerSelectionAuditEventFactoryPort['loginRefused']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authentication.login_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            actor: SYSTEM_ACTOR,
            ...auditCorrelation(input),
        });
    }

    contextCancelled(input: CustomerSelectionContextAuditInput) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authentication.customer_selection.context_cancelled',
            reasonCode: 'completed',
            origin: input.context.origin,
            actor: userActor(input.userId),
            subject: contextSubject(input.contextId),
            ...auditCorrelation(input),
        });
    }

    contextCancellationDenied(
        input: Parameters<CustomerSelectionAuditEventFactoryPort['contextCancellationDenied']>[0]
    ) {
        const identity = denialIdentity(input);

        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authentication.customer_selection.context_cancellation_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            actor: identity.actor,
            ...(identity.subject === undefined ? {} : { subject: identity.subject }),
            ...auditCorrelation(input),
        });
    }

    confirmed(input: CustomerSelectionContextAuditInput & { readonly customerId: CustomerId }) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authentication.customer_selection.confirmed',
            reasonCode: 'completed',
            origin: input.context.origin,
            actor: userActor(input.userId),
            subject: contextSubject(input.contextId),
            scope: { customerId: parseCustomerId(input.customerId) },
            ...auditCorrelation(input),
        });
    }

    confirmationDenied(
        input: Parameters<CustomerSelectionAuditEventFactoryPort['confirmationDenied']>[0]
    ) {
        const identity = denialIdentity(input);

        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authentication.customer_selection.confirmation_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            actor: identity.actor,
            ...(identity.subject === undefined ? {} : { subject: identity.subject }),
            ...auditCorrelation(input),
        });
    }
}

const userActor = (userId: string) => {
    if (userId.length === 0) {
        throw new TypeError('Customer-selection audit input is invalid.');
    }

    return Object.freeze({ kind: 'user' as const, id: userId });
};

const contextSubject = (contextId: string) =>
    Object.freeze({ type: 'customer-selection-context', id: parseUuidV7(contextId) });

const denialIdentity = (
    input: CustomerSelectionContextDenialAuditInput
): { readonly actor: { readonly kind: 'user' | 'system'; readonly id: string }; readonly subject?: { readonly type: string; readonly id: string } } => {
    if (input.contextId !== undefined && input.userId === undefined) {
        throw new TypeError('Customer-selection audit input is invalid.');
    }

    if (input.userId === undefined) {
        return { actor: SYSTEM_ACTOR };
    }

    const actor = userActor(input.userId);

    return input.contextId === undefined
        ? { actor }
        : { actor, subject: contextSubject(input.contextId) };
};

const auditCorrelation = (input: { readonly context: CustomerSelectionContextAuditInput['context'] }) => ({
    ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
    ...(input.context.coordinationId === undefined
        ? {}
        : { coordinationId: parseUuidV7(input.context.coordinationId) }),
});
