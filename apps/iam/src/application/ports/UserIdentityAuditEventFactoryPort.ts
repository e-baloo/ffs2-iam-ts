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

export type UserIdentityProvisioningDenialReason =
    | 'actor-not-authorized'
    | 'user-id-already-exists'
    | 'external-identity-already-bound'
    | 'invalid-command';

export type UserStatusDenialReason =
    | 'actor-not-authorized'
    | 'user-not-found'
    | 'user-unavailable'
    | 'last-platform-operator'
    | 'invalid-command';

export type UserIdentityProvisioningAuditContext = {
    readonly origin: AuditOrigin;
    readonly actor?: AuditEvent['actor'];
    readonly correlationId?: string;
    readonly coordinationId?: UuidV7;
};

/** Deliberately excludes external issuer/subject under the approved initial redaction contract. */
export type UserIdentityProvisioningAuditInput = {
    readonly userId: string;
    readonly occurredAtMs: number;
    readonly context: UserIdentityProvisioningAuditContext;
};

/** A status change names the User only; the actor is the operator (or later the system) in `context`. */
export type UserStatusAuditInput = {
    readonly userId: string;
    /** Only a suspension can carry `provider-account-disabled`; the default is `completed`. */
    readonly reasonCode?: 'provider-account-disabled';
    readonly occurredAtMs: number;
    readonly context: UserIdentityProvisioningAuditContext;
};

export type UserStatusDenialAuditInput = {
    /** Present only once the caller is authorized and the User resolved; otherwise nothing attempted is recorded. */
    readonly userId?: string;
    readonly occurredAtMs: number;
    readonly context: UserIdentityProvisioningAuditContext;
    readonly reasonCode: UserStatusDenialReason;
};

export type UserIdentityAuditEventFactoryPort = {
    userSuspended(input: UserStatusAuditInput): AuditEvent;
    userReactivated(input: UserStatusAuditInput): AuditEvent;
    userStatusChangeDenied(input: UserStatusDenialAuditInput): AuditEvent;
    userIdentityProvisioned(input: UserIdentityProvisioningAuditInput): AuditEvent;
    /** A denial never names the User: the event only records who attempted and why it was refused. */
    userIdentityProvisioningDenied(
        input: Omit<UserIdentityProvisioningAuditInput, 'userId'> & {
            readonly userId?: string;
            readonly reasonCode: UserIdentityProvisioningDenialReason;
        }
    ): AuditEvent;
};
