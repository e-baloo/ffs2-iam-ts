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

import type Database from 'better-sqlite3';
import type {
    LeasedOutboxEvent,
    OutboxClaimRequest,
    OutboxDeliveryPort,
    OutboxFailureUpdate,
} from '../../../application/ports/OutboxDeliveryPort';
import type { OutboxDeliveryMetricsSnapshot, OutboxMetricsPort } from '../../../application/ports/OutboxMetricsPort';

interface OutboxRow {
    readonly event_id: string;
    readonly schema_version: number;
    readonly payload_json: string;
    readonly retry_count: number;
}

interface OutboxMetricsRow {
    readonly pending_count: number;
    readonly pending_payload_bytes: number;
    readonly oldest_pending_created_at_ms: number | null;
    readonly retry_attempts: number;
    readonly quarantined_count: number;
    readonly published_count: number;
    readonly average_publication_lag_ms: number | null;
}

/** Claims and finalizes outbox rows in short SQLite transactions with lease-owner fencing. */
export class SqliteOutboxDeliveryAdapter implements OutboxDeliveryPort, OutboxMetricsPort {
    constructor(private readonly connection: Database.Database) {}

    claimBatch(request: OutboxClaimRequest): readonly LeasedOutboxEvent[] {
        validateClaimRequest(request);

        const transaction = this.connection.transaction(() => {
            const rows = this.connection
                .prepare(`
                    SELECT event_id, schema_version, payload_json, retry_count
                    FROM outbox_events
                    WHERE (state = 'pending' AND next_attempt_at_ms <= ?)
                       OR (state = 'leased' AND lease_expires_at_ms <= ?)
                    ORDER BY created_at_ms ASC, event_id ASC
                    LIMIT ?
                `)
                .all(request.nowMs, request.nowMs, request.limit) as OutboxRow[];
            const claim = this.connection.prepare(`
                UPDATE outbox_events
                SET state = 'leased', lease_owner = ?, lease_expires_at_ms = ?
                WHERE event_id = ?
                  AND ((state = 'pending' AND next_attempt_at_ms <= ?)
                    OR (state = 'leased' AND lease_expires_at_ms <= ?))
            `);
            const claimed: LeasedOutboxEvent[] = [];

            for (const row of rows) {
                const result = claim.run(
                    request.leaseOwner,
                    request.leaseExpiresAtMs,
                    row.event_id,
                    request.nowMs,
                    request.nowMs
                );

                if (result.changes === 1) {
                    claimed.push(
                        Object.freeze({
                            eventId: row.event_id,
                            schemaVersion: row.schema_version,
                            payloadJson: row.payload_json,
                            retryCount: row.retry_count,
                            leaseOwner: request.leaseOwner,
                        })
                    );
                }
            }

            return Object.freeze(claimed);
        });

        return transaction.immediate();
    }

    markPublished(eventId: string, leaseOwner: string, publishedAtMs: number): boolean {
        validateLeaseUpdate(eventId, leaseOwner, publishedAtMs);
        const result = this.connection
            .prepare(`
                UPDATE outbox_events
                SET state = 'published', published_at_ms = ?, lease_owner = NULL,
                    lease_expires_at_ms = NULL, last_error = NULL
                WHERE event_id = ? AND state = 'leased'
                  AND lease_owner = ? AND lease_expires_at_ms > ?
            `)
            .run(publishedAtMs, eventId, leaseOwner, publishedAtMs);

        return result.changes === 1;
    }

    recordFailure(update: OutboxFailureUpdate): boolean {
        validateLeaseUpdate(update.eventId, update.leaseOwner, update.nowMs);

        if (
            !Number.isSafeInteger(update.nextAttemptAtMs) ||
            update.nextAttemptAtMs < update.nowMs ||
            update.safeErrorCode.length === 0
        ) {
            throw new TypeError('Outbox failure update is invalid.');
        }

        const nextState = update.quarantine ? 'quarantined' : 'pending';
        const result = this.connection
            .prepare(`
                UPDATE outbox_events
                SET state = ?, retry_count = retry_count + 1, next_attempt_at_ms = ?,
                    lease_owner = NULL, lease_expires_at_ms = NULL, last_error = ?
                WHERE event_id = ? AND state = 'leased'
                  AND lease_owner = ? AND lease_expires_at_ms > ?
            `)
            .run(
                nextState,
                update.nextAttemptAtMs,
                update.safeErrorCode,
                update.eventId,
                update.leaseOwner,
                update.nowMs
            );

        return result.changes === 1;
    }

    readMetrics(nowMs: number): OutboxDeliveryMetricsSnapshot {
        if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
            throw new TypeError('Outbox metrics reference time is invalid.');
        }

        const row = this.connection
            .prepare(`
                SELECT
                    COALESCE(SUM(CASE WHEN state IN ('pending', 'leased') THEN 1 ELSE 0 END), 0)
                        AS pending_count,
                    COALESCE(SUM(CASE WHEN state IN ('pending', 'leased')
                        THEN length(CAST(payload_json AS BLOB)) ELSE 0 END), 0)
                        AS pending_payload_bytes,
                    MIN(CASE WHEN state IN ('pending', 'leased') THEN created_at_ms END)
                        AS oldest_pending_created_at_ms,
                    COALESCE(SUM(retry_count), 0) AS retry_attempts,
                    COALESCE(SUM(CASE WHEN state = 'quarantined' THEN 1 ELSE 0 END), 0)
                        AS quarantined_count,
                    COALESCE(SUM(CASE WHEN state = 'published' THEN 1 ELSE 0 END), 0)
                        AS published_count,
                    AVG(CASE WHEN state = 'published' THEN published_at_ms - created_at_ms END)
                        AS average_publication_lag_ms
                FROM outbox_events
            `)
            .get() as OutboxMetricsRow;
        const oldestPendingAgeMs =
            row.oldest_pending_created_at_ms === null
                ? 0
                : Math.max(0, nowMs - row.oldest_pending_created_at_ms);

        return Object.freeze({
            pendingCount: row.pending_count,
            pendingPayloadBytes: row.pending_payload_bytes,
            oldestPendingAgeMs,
            retryAttempts: row.retry_attempts,
            quarantinedCount: row.quarantined_count,
            publishedCount: row.published_count,
            averagePublicationLagMs: row.average_publication_lag_ms ?? 0,
        });
    }
}

const validateClaimRequest = (request: OutboxClaimRequest): void => {
    if (
        !Number.isSafeInteger(request.nowMs) ||
        request.nowMs < 0 ||
        !Number.isSafeInteger(request.leaseExpiresAtMs) ||
        request.leaseExpiresAtMs <= request.nowMs ||
        !Number.isSafeInteger(request.limit) ||
        request.limit < 1 ||
        request.leaseOwner.length === 0
    ) {
        throw new TypeError('Outbox claim request is invalid.');
    }
};

const validateLeaseUpdate = (eventId: string, leaseOwner: string, nowMs: number): void => {
    if (
        eventId.length === 0 ||
        leaseOwner.length === 0 ||
        !Number.isSafeInteger(nowMs) ||
        nowMs < 0
    ) {
        throw new TypeError('Outbox lease update is invalid.');
    }
};
