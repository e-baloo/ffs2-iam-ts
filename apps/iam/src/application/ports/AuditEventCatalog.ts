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
import { MachineClientBindingIdSchema, ServicePrincipalIdSchema } from '../../domain/identifiers';

/** Approved event families only. Additional mutation families need separate review before registration. */
export const AUDIT_EVENT_CATALOG = Object.freeze({
    'authentication.customer_selection.context_created': Object.freeze(['completed'] as const),
    'authentication.customer_selection.context_creation_denied': Object.freeze([
        'user-unavailable',
        'security-epoch-changed',
        'authentication-proof-stale',
        'invalid-command',
    ] as const),
    'authentication.customer_selection.list_denied': Object.freeze(['selection-context-unavailable'] as const),
    'authentication.customer_selection.login_denied': Object.freeze(['no-eligible-customer'] as const),
    'authentication.customer_selection.context_cancelled': Object.freeze(['completed'] as const),
    'authentication.customer_selection.context_cancellation_denied': Object.freeze([
        'selection-context-unavailable',
        'invalid-command',
    ] as const),
    'authentication.customer_selection.confirmed': Object.freeze(['completed'] as const),
    'authentication.customer_selection.confirmation_denied': Object.freeze([
        'selection-context-unavailable',
        'customer-not-eligible',
        'invalid-command',
    ] as const),
    'user.identity.provisioned': Object.freeze(['completed'] as const),
    'user.identity.provision_denied': Object.freeze([
        'user-id-already-exists',
        'external-identity-already-bound',
        'invalid-command',
    ] as const),
    'membership.customer.created': Object.freeze(['completed'] as const),
    'membership.customer.creation_denied': Object.freeze([
        'user-unavailable',
        'customer-unavailable',
        'membership-already-exists',
        'invalid-command',
    ] as const),
    'membership.tenant.created': Object.freeze(['completed'] as const),
    'membership.tenant.creation_denied': Object.freeze([
        'user-unavailable',
        'customer-unavailable',
        'customer-membership-unavailable',
        'tenant-unavailable',
        'tenant-membership-already-exists',
        'invalid-command',
    ] as const),
    'session.customer.created': Object.freeze(['completed'] as const),
    'session.customer.creation_denied': Object.freeze([
        'resolved-session-deadline-expired',
        'customer-session-creation-unavailable',
        'invalid-command',
    ] as const),
    'session.customer.revoked': Object.freeze(['completed'] as const),
    'session.customer.revocation_denied': Object.freeze(['session-not-found', 'invalid-command'] as const),
    'session.customer.logout': Object.freeze(['completed'] as const),
    'session.customer.logout_denied': Object.freeze([
        'session-not-found',
        'session-not-active',
        'invalid-command',
    ] as const),
    'session.customer.switched': Object.freeze(['completed'] as const),
    'session.customer.switch_denied': Object.freeze([
        'session-not-found',
        'target-customer-unavailable',
        'membership-unavailable',
        'invalid-command',
    ] as const),
    'session.refresh.replay_detected': Object.freeze(['refresh-credential-reuse'] as const),
    'iam.bootstrap.operator_created': Object.freeze(['completed'] as const),
    'iam.bootstrap.operator_creation_denied': Object.freeze([
        'bootstrap-already-completed',
        'bootstrap-prerequisite-unavailable',
        'invalid-command',
    ] as const),
    'iam.bootstrap.operator_role_assigned': Object.freeze(['completed'] as const),
    'iam.bootstrap.operator_role_assignment_denied': Object.freeze([
        'operator-not-found',
        'role-not-found',
        'assignment-already-exists',
        'invalid-command',
    ] as const),
    'machine.principal.created': Object.freeze(['completed'] as const),
    'machine.principal.creation_denied': Object.freeze([
        'customer-unavailable',
        'machine-principal-already-exists',
        'client-identity-already-bound',
        'invalid-command',
    ] as const),
    'machine.binding.created': Object.freeze(['completed'] as const),
    'machine.binding.creation_denied': Object.freeze([
        'machine-principal-unavailable',
        'client-identity-already-bound',
        'active-binding-limit-reached',
        'invalid-command',
    ] as const),
    'machine.binding.retired': Object.freeze(['completed'] as const),
    'machine.binding.retirement_denied': Object.freeze(['binding-not-found', 'invalid-command'] as const),
} as const);

export type AuditAction = keyof typeof AUDIT_EVENT_CATALOG;
export type AuditReasonCode = (typeof AUDIT_EVENT_CATALOG)[AuditAction][number];

const allowedOrigins = new Set<AuditOrigin>([
    'http',
    'grpc',
    'local-bootstrap',
    'organization-consumer',
    'internal',
]);

/** Checks a runtime origin against the closed initial catalog set. */
export const isAuditOrigin = (value: string): value is AuditOrigin => allowedOrigins.has(value as AuditOrigin);

/** Checks an action/reason pair without accepting cross-action reason leakage. */
export const isApprovedAuditEvent = (action: string, reasonCode: string): boolean => {
    const reasons = Object.hasOwn(AUDIT_EVENT_CATALOG, action)
        ? AUDIT_EVENT_CATALOG[action as AuditAction]
        : undefined;

    return reasons !== undefined && (reasons as readonly string[]).includes(reasonCode);
};

/** Enforces the fixed subject/scope/link shape for the approved machine lifecycle events. */
export const isValidMachinePrincipalAuditMetadata = (
    event: Pick<AuditEvent, 'action' | 'machinePrincipalId' | 'scope' | 'subject'>
): boolean => {
    switch (event.action) {
        case 'machine.principal.created':
            return (
                event.machinePrincipalId === undefined &&
                event.subject?.type === 'machine-principal' &&
                ServicePrincipalIdSchema.safeParse(event.subject.id).success &&
                hasCustomerOnlyScope(event.scope)
            );
        case 'machine.principal.creation_denied':
            return event.machinePrincipalId === undefined && event.subject === undefined && event.scope === undefined;
        case 'machine.binding.created':
        case 'machine.binding.retired':
            return (
                isValidServicePrincipalId(event.machinePrincipalId) &&
                event.subject?.type === 'machine-binding' &&
                MachineClientBindingIdSchema.safeParse(event.subject.id).success &&
                hasCustomerOnlyScope(event.scope)
            );
        case 'machine.binding.creation_denied':
        case 'machine.binding.retirement_denied':
            return (
                isValidServicePrincipalId(event.machinePrincipalId) &&
                event.subject === undefined &&
                event.scope === undefined
            );
        default:
            return event.machinePrincipalId === undefined;
    }
};

const isValidServicePrincipalId = (value: string | undefined): boolean =>
    value !== undefined && ServicePrincipalIdSchema.safeParse(value).success;

const hasCustomerOnlyScope = (scope: AuditEvent['scope']): boolean =>
    scope !== undefined && !('kind' in scope) && scope.customerId.length > 0 && scope.tenantId === undefined;
