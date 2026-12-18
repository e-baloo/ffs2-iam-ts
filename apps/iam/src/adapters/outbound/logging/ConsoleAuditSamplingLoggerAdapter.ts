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

import type {
    AuditSamplingLoggerPort,
    AuditSuppressionDiagnostic,
} from '../../../application/ports/AuditSamplingLoggerPort';
import { isApprovedAuditEvent } from '../../../application/ports/AuditEventCatalog';

/** Best-effort sanitized line with the action, reason and count only: no principal, permission or resource. */
export class ConsoleAuditSamplingLoggerAdapter implements AuditSamplingLoggerPort {
    constructor(private readonly write: (line: string) => void = line => console.error(line)) {}

    logSuppressed(diagnostic: AuditSuppressionDiagnostic): void {
        try {
            if (
                !isApprovedAuditEvent(diagnostic.action, diagnostic.reasonCode) ||
                !Number.isSafeInteger(diagnostic.suppressed) ||
                diagnostic.suppressed <= 0
            ) {
                return;
            }

            this.write(
                JSON.stringify({
                    component: 'iam',
                    type: 'audit-events-suppressed',
                    action: diagnostic.action,
                    reasonCode: diagnostic.reasonCode,
                    suppressed: diagnostic.suppressed,
                    windowMs: diagnostic.windowMs,
                })
            );
        } catch {
            // A fallback logger must never change a decision or an issuance.
        }
    }
}
