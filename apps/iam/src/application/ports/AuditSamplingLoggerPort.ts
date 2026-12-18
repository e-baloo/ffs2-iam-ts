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

export type AuditSuppressionDiagnostic = Readonly<{
    action: AuditAction;
    reasonCode: AuditReasonCode;
    /** Occurrences of one (principal, permission, reason) key that the sampling window kept out of the audit. */
    suppressed: number;
    windowMs: number;
}>;

/** Operational trace of sampled-out audit events: counts only, never an identifier, never durable evidence. */
export type AuditSamplingLoggerPort = {
    logSuppressed(diagnostic: AuditSuppressionDiagnostic): void;
};
