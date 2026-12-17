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

/**
 * Local retention boundary for ended sessions. Each method removes at most `limit` complete aggregates in one
 * short transaction and returns how many it removed; it never touches audit or outbox evidence. A session is
 * ended once it is revoked or its idle deadline has passed (refresh and authorized activity both require a
 * future idle deadline, so an idle-expired session can never be revived); it is purged when that moment is at or
 * before `notAfterMs`.
 */
export type SessionRetentionMaintenancePort = {
    /** Customer sessions with their refresh families, refresh credentials and authentication evidence. */
    purgeEndedCustomerSessions(notAfterMs: number, limit: number): number;
    /** Global operator sessions with their refresh families and refresh credentials. */
    purgeEndedOperatorSessions(notAfterMs: number, limit: number): number;
    /** Customer-selection contexts whose short lifetime ended at or before `notAfterMs`, whatever their status. */
    purgeFinishedSelectionContexts(notAfterMs: number, limit: number): number;
};
