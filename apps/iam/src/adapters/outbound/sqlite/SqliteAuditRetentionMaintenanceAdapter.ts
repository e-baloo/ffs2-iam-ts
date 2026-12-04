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
    AuditRetentionMaintenancePort,
    PublishedAuditCandidate,
} from '../../../application/ports/AuditRetentionMaintenancePort';

interface AuditCandidateRow {
    readonly event_id: string;
    readonly occurred_at_ms: number;
}

const MAXIMUM_DELETE_BATCH_SIZE = 500;

/** Queries only published metadata and atomically removes its matching outbox and audit evidence. */
export class SqliteAuditRetentionMaintenanceAdapter implements AuditRetentionMaintenancePort {
    constructor(private readonly connection: Database.Database) {}

    listPublishedCandidates(notAfterMs: number, limit: number): readonly PublishedAuditCandidate[] {
        if (
            !Number.isSafeInteger(notAfterMs) ||
            notAfterMs < 0 ||
            !Number.isSafeInteger(limit) ||
            limit < 1 ||
            limit > MAXIMUM_DELETE_BATCH_SIZE
        ) {
            throw new TypeError('Audit retention candidate query is invalid.');
        }

        const rows = this.connection
            .prepare(`
                SELECT audit.event_id, audit.occurred_at_ms
                FROM audit_events AS audit
                INNER JOIN outbox_events AS outbox ON outbox.event_id = audit.event_id
                WHERE outbox.state = 'published' AND audit.occurred_at_ms <= ?
                ORDER BY audit.occurred_at_ms ASC, audit.event_id ASC
                LIMIT ?
            `)
            .all(notAfterMs, limit) as AuditCandidateRow[];

        return Object.freeze(
            rows.map(row => Object.freeze({ eventId: row.event_id, occurredAtMs: row.occurred_at_ms }))
        );
    }

    deletePublishedEvidence(eventIds: readonly string[]): number {
        const ids = [...new Set(eventIds)];

        if (ids.length > MAXIMUM_DELETE_BATCH_SIZE || ids.some(eventId => eventId.length === 0)) {
            throw new TypeError('Audit retention delete request is invalid.');
        }

        if (ids.length === 0) {
            return 0;
        }

        const placeholders = ids.map(() => '?').join(', ');
        const transaction = this.connection.transaction(() => {
            const publishedIds = this.connection
                .prepare(`SELECT event_id FROM outbox_events WHERE state = 'published' AND event_id IN (${placeholders})`)
                .all(...ids)
                .map(row => (row as { readonly event_id: string }).event_id);

            if (publishedIds.length === 0) {
                return 0;
            }

            const publishedPlaceholders = publishedIds.map(() => '?').join(', ');
            this.connection
                .prepare(
                    `DELETE FROM outbox_events WHERE state = 'published' AND event_id IN (${publishedPlaceholders})`
                )
                .run(...publishedIds);
            const deleted = this.connection
                .prepare(`DELETE FROM audit_events WHERE event_id IN (${publishedPlaceholders})`)
                .run(...publishedIds);

            return deleted.changes;
        });

        return transaction.immediate();
    }
}
