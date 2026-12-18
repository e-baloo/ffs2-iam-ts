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
import type { CustomerSessionAuditContext } from './CustomerSessionAuditEventFactoryPort';

export type OperatorSessionAuditContext = CustomerSessionAuditContext;
export type OperatorSessionCreationDenialReason =
    | 'identity-unavailable'
    | 'resolved-session-deadline-expired'
    | 'operator-session-creation-unavailable'
    | 'authentication-proof-stale'
    | 'invalid-command';
export type OperatorSessionLogoutDenialReason = 'session-not-found' | 'session-not-active' | 'invalid-command';

/** Excludes session identifiers and credentials under the approved initial redaction contract. */
export type OperatorSessionAuditInput = {
    readonly userId: string;
    readonly occurredAtMs: number;
    readonly context: OperatorSessionAuditContext;
};

export type OperatorSessionCreationDenialAuditInput = {
    /** Present only when the User could be resolved before the denial. */
    readonly userId?: string;
    readonly occurredAtMs: number;
    readonly context: OperatorSessionAuditContext;
    readonly reasonCode: OperatorSessionCreationDenialReason;
};

export type OperatorSessionLogoutDenialAuditInput = {
    /** Present only after the access token authenticated. */
    readonly userId?: string;
    readonly occurredAtMs: number;
    readonly context: OperatorSessionAuditContext;
    readonly reasonCode: OperatorSessionLogoutDenialReason;
};

/** Platform-scoped events for the global operator session lifecycle; none names a customer. */
export type OperatorSessionAuditEventFactoryPort = {
    operatorSessionCreated(input: OperatorSessionAuditInput): AuditEvent;
    operatorSessionCreationDenied(input: OperatorSessionCreationDenialAuditInput): AuditEvent;
    operatorSessionRevoked(input: OperatorSessionAuditInput): AuditEvent;
    operatorSessionLoggedOut(input: OperatorSessionAuditInput): AuditEvent;
    operatorSessionLogoutDenied(input: OperatorSessionLogoutDenialAuditInput): AuditEvent;
    operatorRefreshCredentialReplayDetected(input: OperatorSessionAuditInput): AuditEvent;
};
