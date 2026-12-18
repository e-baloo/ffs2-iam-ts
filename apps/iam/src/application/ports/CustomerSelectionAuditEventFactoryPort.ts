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

import type { CustomerId } from '../../domain/identifiers';
import type { AuditEvent, AuditOrigin } from './AuditOutboxPort';
import type { UuidV7 } from '../../types/UuidV7';

export type CustomerSelectionContextCreationDenialReason =
    | 'user-unavailable'
    | 'security-epoch-changed'
    | 'authentication-proof-stale'
    | 'invalid-command';
export type CustomerSelectionListDenialReason = 'selection-context-unavailable';
export type CustomerSelectionLoginDenialReason = 'no-eligible-customer';
/** Refusals of a verified provider login that did not reach an active IAM User (ADR-093). */
export type CustomerLoginRefusalReason = 'identity-unavailable' | 'authentication-proof-stale';
export type CustomerSelectionContextCancellationDenialReason = 'selection-context-unavailable' | 'invalid-command';
export type CustomerSelectionConfirmationDenialReason =
    | 'selection-context-unavailable'
    | 'customer-not-eligible'
    | 'invalid-command';

export type CustomerSelectionAuditContext = {
    readonly origin: AuditOrigin;
    readonly correlationId?: string;
    readonly coordinationId?: UuidV7;
};

export type CustomerSelectionAuditInput = {
    readonly occurredAtMs: number;
    readonly context: CustomerSelectionAuditContext;
};

export type CustomerSelectionContextAuditInput = CustomerSelectionAuditInput & {
    readonly userId: string;
    readonly contextId: UuidV7;
};

export type CustomerSelectionContextCreationDenialAuditInput = CustomerSelectionAuditInput & {
    /** Omit when verified OIDC evidence did not resolve an IAM User. */
    readonly userId?: string;
    readonly reasonCode: CustomerSelectionContextCreationDenialReason;
};

export type CustomerSelectionContextDenialAuditInput = CustomerSelectionAuditInput & {
    /** Omit when the attempted context could not be resolved. */
    readonly userId?: string;
    /** Omit when the attempted context could not be resolved. */
    readonly contextId?: UuidV7;
};

export type CustomerSelectionAuditEventFactoryPort = {
    contextCreated(input: CustomerSelectionContextAuditInput): AuditEvent;
    contextCreationDenied(input: CustomerSelectionContextCreationDenialAuditInput): AuditEvent;
    listDenied(input: CustomerSelectionAuditInput & { readonly reasonCode: CustomerSelectionListDenialReason }): AuditEvent;
    loginDenied(
        input: CustomerSelectionAuditInput & {
            readonly userId: string;
            readonly reasonCode: CustomerSelectionLoginDenialReason;
        }
    ): AuditEvent;
    /** Anonymous by design: the identity did not resolve to an active User, so there is no actor subject or scope. */
    loginRefused(input: CustomerSelectionAuditInput & { readonly reasonCode: CustomerLoginRefusalReason }): AuditEvent;
    contextCancelled(input: CustomerSelectionContextAuditInput): AuditEvent;
    contextCancellationDenied(
        input: CustomerSelectionContextDenialAuditInput & {
            readonly reasonCode: CustomerSelectionContextCancellationDenialReason;
        }
    ): AuditEvent;
    confirmed(input: CustomerSelectionContextAuditInput & { readonly customerId: CustomerId }): AuditEvent;
    confirmationDenied(
        input: CustomerSelectionContextDenialAuditInput & {
            readonly reasonCode: CustomerSelectionConfirmationDenialReason;
        }
    ): AuditEvent;
};
