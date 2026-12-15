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
import type { UuidV7 } from '../../types/UuidV7';

export type CustomerSessionCreationDenialReason =
    | 'resolved-session-deadline-expired'
    | 'customer-session-creation-unavailable'
    | 'invalid-command';
export type CustomerSessionRevocationDenialReason = 'session-not-found' | 'invalid-command';
export type CustomerSessionLogoutDenialReason = 'session-not-found' | 'session-not-active' | 'invalid-command';
export type CustomerSessionSwitchDenialReason =
    | 'session-not-found'
    | 'target-customer-unavailable'
    | 'membership-unavailable'
    | 'invalid-command';

export interface CustomerSessionAuditContext {
    readonly origin: AuditOrigin;
    readonly actor?: AuditEvent['actor'];
    readonly correlationId?: string;
    readonly coordinationId?: UuidV7;
}

/** Excludes session identifiers and credentials under the approved initial redaction contract. */
export interface CustomerSessionAuditInput {
    readonly userId: string;
    readonly customerId: string;
    readonly occurredAtMs: number;
    readonly context: CustomerSessionAuditContext;
}

/** Redacted input for a missing-session denial; deliberately has no attempted session identifier. */
export interface CustomerSessionRevocationDenialAuditInput {
    readonly occurredAtMs: number;
    readonly context: CustomerSessionAuditContext;
}

/** Fixed, redacted logout denial input; includes identity scope only after token authentication. */
export interface CustomerSessionLogoutDenialAuditInput {
    readonly occurredAtMs: number;
    readonly context: CustomerSessionAuditContext;
    readonly userId?: string;
    readonly customerId?: string;
    readonly reasonCode: CustomerSessionLogoutDenialReason;
}

/** Fixed, redacted switch event input; session IDs and credentials are excluded. */
export interface CustomerSessionSwitchedAuditInput {
    readonly userId: string;
    readonly previousCustomerId: string;
    readonly targetCustomerId: string;
    readonly occurredAtMs: number;
    readonly context: CustomerSessionAuditContext;
}

/** Denial input deliberately excludes any unresolved customer identifier. */
export interface CustomerSessionSwitchDenialAuditInput {
    readonly occurredAtMs: number;
    readonly context: CustomerSessionAuditContext;
    readonly userId?: string;
    readonly reasonCode: CustomerSessionSwitchDenialReason;
}

export interface CustomerSessionAuditEventFactoryPort {
    customerSessionCreated(input: CustomerSessionAuditInput): AuditEvent;
    customerSessionCreationDenied(
        input: CustomerSessionAuditInput & { readonly reasonCode: CustomerSessionCreationDenialReason }
    ): AuditEvent;
    customerSessionRevoked(input: CustomerSessionAuditInput): AuditEvent;
    customerSessionRevocationDenied(
        input: CustomerSessionRevocationDenialAuditInput & { readonly reasonCode: CustomerSessionRevocationDenialReason }
    ): AuditEvent;
    customerSessionLoggedOut(input: CustomerSessionAuditInput): AuditEvent;
    customerSessionLogoutDenied(input: CustomerSessionLogoutDenialAuditInput): AuditEvent;
    customerSessionSwitched(input: CustomerSessionSwitchedAuditInput): AuditEvent;
    customerSessionSwitchDenied(input: CustomerSessionSwitchDenialAuditInput): AuditEvent;
    refreshCredentialReplayDetected(input: CustomerSessionAuditInput): AuditEvent;
}
