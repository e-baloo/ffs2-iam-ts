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

export interface CustomerSessionAuditContext {
    readonly origin: string;
    readonly actor?: AuditEvent['actor'];
    readonly correlationId?: string;
}

/** Excludes session identifiers and credentials until the audit catalog/redaction contract is approved. */
export interface CustomerSessionAuditInput {
    readonly userId: string;
    readonly customerId: string;
    readonly occurredAtMs: number;
    readonly context: CustomerSessionAuditContext;
}

export interface CustomerSessionAuditEventFactoryPort {
    customerSessionCreated(input: CustomerSessionAuditInput): AuditEvent;
    customerSessionCreationDenied(
        input: CustomerSessionAuditInput & { readonly reasonCode: string }
    ): AuditEvent;
}
