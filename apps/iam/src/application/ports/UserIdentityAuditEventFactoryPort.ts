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
    | 'user-id-already-exists'
    | 'external-identity-already-bound'
    | 'invalid-command';

export interface UserIdentityProvisioningAuditContext {
    readonly origin: AuditOrigin;
    readonly actor?: AuditEvent['actor'];
    readonly correlationId?: string;
    readonly coordinationId?: UuidV7;
}

/** Deliberately excludes external issuer/subject under the approved initial redaction contract. */
export interface UserIdentityProvisioningAuditInput {
    readonly userId: string;
    readonly occurredAtMs: number;
    readonly context: UserIdentityProvisioningAuditContext;
}

export interface UserIdentityAuditEventFactoryPort {
    userIdentityProvisioned(input: UserIdentityProvisioningAuditInput): AuditEvent;
    userIdentityProvisioningDenied(
        input: UserIdentityProvisioningAuditInput & { readonly reasonCode: UserIdentityProvisioningDenialReason }
    ): AuditEvent;
}
