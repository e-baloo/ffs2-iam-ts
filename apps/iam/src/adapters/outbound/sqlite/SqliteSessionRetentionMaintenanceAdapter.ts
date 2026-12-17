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
import type { SessionRetentionMaintenancePort } from '../../../application/ports/SessionRetentionMaintenancePort';

const MAXIMUM_BATCH_SIZE = 500;

/** Removes ended sessions and finished selection contexts, one bounded immediate transaction per call. */
export class SqliteSessionRetentionMaintenanceAdapter implements SessionRetentionMaintenancePort {
    constructor(private readonly connection: Database.Database) {}

    purgeEndedCustomerSessions(notAfterMs: number, limit: number): number {
        validate(notAfterMs, limit);

        return this.connection
            .transaction(() => {
                const ids = this.selectEndedSessionIds('sessions', notAfterMs, limit);

                if (ids.length === 0) {
                    return 0;
                }

                const placeholders = ids.map(() => '?').join(', ');
                const families = `SELECT family_id FROM refresh_families WHERE session_id IN (${placeholders})`;

                this.connection.prepare(`DELETE FROM refresh_credentials WHERE family_id IN (${families})`).run(...ids);
                this.connection.prepare(`DELETE FROM refresh_families WHERE session_id IN (${placeholders})`).run(...ids);
                this.connection
                    .prepare(`DELETE FROM session_authentication_evidence WHERE session_id IN (${placeholders})`)
                    .run(...ids);

                return this.connection.prepare(`DELETE FROM sessions WHERE session_id IN (${placeholders})`).run(...ids)
                    .changes;
            })
            .immediate();
    }

    purgeEndedOperatorSessions(notAfterMs: number, limit: number): number {
        validate(notAfterMs, limit);

        return this.connection
            .transaction(() => {
                const ids = this.selectEndedSessionIds('operator_sessions', notAfterMs, limit);

                if (ids.length === 0) {
                    return 0;
                }

                const placeholders = ids.map(() => '?').join(', ');
                const families = `SELECT family_id FROM operator_refresh_families WHERE session_id IN (${placeholders})`;

                this.connection
                    .prepare(`DELETE FROM operator_refresh_credentials WHERE family_id IN (${families})`)
                    .run(...ids);
                this.connection
                    .prepare(`DELETE FROM operator_refresh_families WHERE session_id IN (${placeholders})`)
                    .run(...ids);

                return this.connection
                    .prepare(`DELETE FROM operator_sessions WHERE session_id IN (${placeholders})`)
                    .run(...ids).changes;
            })
            .immediate();
    }

    purgeFinishedSelectionContexts(notAfterMs: number, limit: number): number {
        validate(notAfterMs, limit);

        return this.connection
            .transaction(
                () =>
                    this.connection
                        .prepare(
                            `DELETE FROM customer_selection_contexts WHERE ticket_digest IN (
                                SELECT ticket_digest FROM customer_selection_contexts
                                WHERE expires_at_ms <= ? ORDER BY expires_at_ms LIMIT ?
                            )`
                        )
                        .run(notAfterMs, limit).changes
            )
            .immediate();
    }

    /** Ended means revoked or idle-expired; both comparisons use an index (the table name is a closed literal). */
    private selectEndedSessionIds(table: 'sessions' | 'operator_sessions', notAfterMs: number, limit: number): string[] {
        return (
            this.connection
                .prepare(
                    `SELECT session_id FROM ${table}
                     WHERE idle_expires_at_ms <= ? OR revoked_at_ms <= ?
                     LIMIT ?`
                )
                .all(notAfterMs, notAfterMs, limit) as readonly { session_id: string }[]
        ).map(row => row.session_id);
    }
}

const validate = (notAfterMs: number, limit: number): void => {
    if (
        !Number.isSafeInteger(notAfterMs) ||
        notAfterMs < 0 ||
        !Number.isSafeInteger(limit) ||
        limit < 1 ||
        limit > MAXIMUM_BATCH_SIZE
    ) {
        throw new TypeError('Session retention request is invalid.');
    }
};
