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
import type { UserIdentityProvisioningAuditContext } from './UserIdentityAuditEventFactoryPort';

export type PlatformOperatorBindingDenialReason =
    | 'actor-not-authorized'
    | 'user-not-found'
    | 'user-unavailable'
    | 'last-platform-operator'
    | 'invalid-command';

/** A binding change names the target User only; the actor is the platform operator in `context`. */
export type PlatformOperatorBindingAuditInput = {
    readonly userId: string;
    readonly occurredAtMs: number;
    readonly context: UserIdentityProvisioningAuditContext;
};

export type PlatformOperatorBindingDenialAuditInput = {
    /** Present only once the caller is authorized and the User resolved; otherwise nothing attempted is recorded. */
    readonly userId?: string;
    readonly occurredAtMs: number;
    readonly context: UserIdentityProvisioningAuditContext;
    readonly reasonCode: PlatformOperatorBindingDenialReason;
};

export type PlatformOperatorBindingAuditEventFactoryPort = {
    operatorGranted(input: PlatformOperatorBindingAuditInput): AuditEvent;
    operatorRevoked(input: PlatformOperatorBindingAuditInput): AuditEvent;
    operatorChangeDenied(input: PlatformOperatorBindingDenialAuditInput): AuditEvent;
};
