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

import type { AuditAction, AuditReasonCode } from './AuditEventCatalog';
import type { UuidV7 } from '../../types/UuidV7';

export type AuditFailureDiagnostic = Readonly<{
    readonly failureCode: 'audit-transaction-rolled-back' | 'local-state-store-unavailable';
    readonly operation: 'audit-outbox-append' | 'customer-session-refresh' | 'operator-session-refresh';
    readonly eventId?: UuidV7;
    readonly action?: AuditAction;
    readonly reasonCode?: AuditReasonCode;
}>;

/** Best-effort operational trace only; never durable evidence or a substitute for the outbox. */
export type AuditFailureLoggerPort = {
    log(diagnostic: AuditFailureDiagnostic): void;
};
