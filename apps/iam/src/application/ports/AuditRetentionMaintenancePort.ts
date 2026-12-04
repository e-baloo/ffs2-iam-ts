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

export interface PublishedAuditCandidate {
    readonly eventId: string;
    readonly occurredAtMs: number;
}

/** Local retention boundary exposes only metadata needed to age and atomically remove published evidence. */
export interface AuditRetentionMaintenancePort {
    listPublishedCandidates(notAfterMs: number, limit: number): readonly PublishedAuditCandidate[];
    deletePublishedEvidence(eventIds: readonly string[]): number;
}
