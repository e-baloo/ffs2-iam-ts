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

import type { AuditFailureDiagnostic, AuditFailureLoggerPort } from '../../../application/ports/AuditFailureLoggerPort';
import { isApprovedAuditEvent } from '../../../application/ports/AuditEventCatalog';

/** Best-effort sanitized fallback; never writes event payloads, actor/subject IDs, or credentials. */
export class ConsoleAuditFailureLoggerAdapter implements AuditFailureLoggerPort {
    constructor(private readonly write: (line: string) => void = line => console.error(line)) {}

    log(diagnostic: AuditFailureDiagnostic): void {
        const hasApprovedCodes =
            diagnostic.action !== undefined &&
            diagnostic.reasonCode !== undefined &&
            isApprovedAuditEvent(diagnostic.action, diagnostic.reasonCode);

        try {
            this.write(
                JSON.stringify({
                    component: 'iam',
                    type:
                        diagnostic.failureCode === 'audit-transaction-rolled-back'
                            ? 'audit-persistence-failed'
                            : 'local-state-store-unavailable',
                    failureCode: diagnostic.failureCode,
                    operation: diagnostic.operation,
                    ...(diagnostic.eventId === undefined ? {} : { eventId: diagnostic.eventId }),
                    ...(hasApprovedCodes
                        ? { action: diagnostic.action, reasonCode: diagnostic.reasonCode }
                        : {}),
                })
            );
        } catch {
            // A fallback logger must never change a deny or roll back behavior.
        }
    }
}
