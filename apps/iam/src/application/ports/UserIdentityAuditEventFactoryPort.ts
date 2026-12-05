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

export interface UserIdentityProvisioningAuditContext {
    readonly origin: string;
    readonly actor?: AuditEvent['actor'];
    readonly correlationId?: string;
}

/** Deliberately excludes issuer and subject until the audit catalog/redaction contract is approved. */
export interface UserIdentityProvisioningAuditInput {
    readonly userId: string;
    readonly occurredAtMs: number;
    readonly context: UserIdentityProvisioningAuditContext;
}

export interface UserIdentityAuditEventFactoryPort {
    userIdentityProvisioned(input: UserIdentityProvisioningAuditInput): AuditEvent;
    userIdentityProvisioningDenied(
        input: UserIdentityProvisioningAuditInput & { readonly reasonCode: string }
    ): AuditEvent;
}
