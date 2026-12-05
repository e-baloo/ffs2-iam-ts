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
    CustomerSessionCreation,
    CustomerSessionRecord,
    SessionActivityOutcome,
    SessionRevocationOutcome,
    SessionRepositoryPort,
} from '../../../application/ports/SessionRepositoryPort';

interface SessionRow {
    readonly session_id: string;
    readonly user_id: string;
    readonly customer_id: string;
    readonly user_security_epoch: number;
    readonly created_at_ms: number;
    readonly last_activity_at_ms: number;
    readonly idle_timeout_ms: number;
    readonly idle_expires_at_ms: number;
    readonly absolute_expires_at_ms: number;
    readonly revoked_at_ms: number | null;
    readonly version: number;
}

interface SessionWithUserRow extends SessionRow {
    readonly user_status: 'active' | 'suspended' | 'deleted';
    readonly current_user_security_epoch: number;
}

/** Explicit SQLite mapping for customer-bound session creation and activity. */
export class SqliteSessionRepository implements SessionRepositoryPort {
    constructor(private readonly connection: Database.Database) {}

    createCustomerSession(session: CustomerSessionCreation): boolean {
        validateSessionCreation(session);

        const idleExpiresAtMs = Math.min(
            session.absoluteExpiresAtMs,
            addDurationClamped(session.createdAtMs, session.idleTimeoutMs)
        );

        const result = this.connection
            .prepare(`
                INSERT INTO sessions (
                    session_id,
                    user_id,
                    customer_id,
                    user_security_epoch,
                    created_at_ms,
                    last_activity_at_ms,
                    idle_timeout_ms,
                    idle_expires_at_ms,
                    absolute_expires_at_ms
                )
                SELECT
                    ?,
                    users.user_id,
                    ?,
                    users.security_epoch,
                    ?,
                    ?,
                    ?,
                    ?,
                    ?
                FROM users
                INNER JOIN customer_memberships
                    ON customer_memberships.user_id = users.user_id
                    AND customer_memberships.customer_id = ?
                INNER JOIN customer_refs
                    ON customer_refs.customer_id = customer_memberships.customer_id
                WHERE users.user_id = ?
                    AND users.status = 'active'
                    AND customer_memberships.status = 'active'
                    AND customer_refs.status = 'active'
            `)
            .run(
                session.sessionId,
                session.customerId,
                session.createdAtMs,
                session.createdAtMs,
                session.idleTimeoutMs,
                idleExpiresAtMs,
                session.absoluteExpiresAtMs,
                session.customerId,
                session.userId
            );

        return result.changes === 1;
    }

    findCustomerSession(sessionId: string): CustomerSessionRecord | undefined {
        const row = this.connection.prepare('SELECT * FROM sessions WHERE session_id = ?').get(sessionId) as
            | SessionRow
            | undefined;

        return row === undefined ? undefined : mapSessionRow(row);
    }

    recordAuthorizedActivity(sessionId: string, nowMs: number): SessionActivityOutcome {
        validateTimestamp(nowMs, 'Session activity timestamp');

        const row = this.connection
            .prepare(`
                SELECT
                    sessions.*,
                    users.status AS user_status,
                    users.security_epoch AS current_user_security_epoch
                FROM sessions
                INNER JOIN users ON users.user_id = sessions.user_id
                WHERE sessions.session_id = ?
            `)
            .get(sessionId) as SessionWithUserRow | undefined;

        if (row === undefined) {
            return { status: 'not-found' };
        }

        if (row.revoked_at_ms !== null) {
            return { status: 'revoked' };
        }

        if (row.user_status !== 'active') {
            return { status: 'user-unavailable' };
        }

        if (row.current_user_security_epoch !== row.user_security_epoch) {
            return { status: 'security-epoch-changed' };
        }

        if (nowMs >= row.absolute_expires_at_ms) {
            return { status: 'absolute-expired' };
        }

        if (nowMs >= row.idle_expires_at_ms) {
            return { status: 'idle-expired' };
        }

        const lastActivityAtMs = Math.max(row.last_activity_at_ms, nowMs);
        const idleExpiresAtMs = Math.min(
            row.absolute_expires_at_ms,
            addDurationClamped(nowMs, row.idle_timeout_ms)
        );
        const result = this.connection
            .prepare(`
                UPDATE sessions
                SET last_activity_at_ms = ?,
                    idle_expires_at_ms = ?,
                    version = version + 1
                WHERE session_id = ?
                    AND version = ?
                    AND revoked_at_ms IS NULL
                    AND EXISTS (
                        SELECT 1 FROM users
                        WHERE users.user_id = sessions.user_id
                            AND users.status = 'active'
                            AND users.security_epoch = sessions.user_security_epoch
                    )
            `)
            .run(lastActivityAtMs, idleExpiresAtMs, sessionId, row.version);

        if (result.changes !== 1) {
            return { status: 'changed-concurrently' };
        }

        return {
            status: 'recorded',
            session: {
                ...mapSessionRow(row),
                lastActivityAtMs,
                idleExpiresAtMs,
                version: row.version + 1,
            },
        };
    }

    revokeCustomerSession(sessionId: string, revokedAtMs: number): SessionRevocationOutcome {
        validateTimestamp(revokedAtMs, 'Session revocation timestamp');

        const current = this.connection
            .prepare('SELECT created_at_ms, revoked_at_ms FROM sessions WHERE session_id = ?')
            .get(sessionId) as Pick<SessionRow, 'created_at_ms' | 'revoked_at_ms'> | undefined;

        if (current === undefined) {
            return { status: 'not-found' };
        }

        if (current.revoked_at_ms !== null) {
            return { status: 'already-revoked' };
        }

        if (current.created_at_ms > revokedAtMs) {
            throw new TypeError('Session revocation timestamp precedes session creation.');
        }

        const result = this.connection
            .prepare(`
                UPDATE sessions
                SET revoked_at_ms = ?, version = version + 1
                WHERE session_id = ?
                    AND revoked_at_ms IS NULL
                    AND created_at_ms <= ?
            `)
            .run(revokedAtMs, sessionId, revokedAtMs);

        if (result.changes === 1) {
            return { status: 'revoked' };
        }

        const latest = this.connection
            .prepare('SELECT revoked_at_ms FROM sessions WHERE session_id = ?')
            .get(sessionId) as Pick<SessionRow, 'revoked_at_ms'> | undefined;

        return latest === undefined
            ? { status: 'not-found' }
            : latest.revoked_at_ms === null
              ? { status: 'not-found' }
              : { status: 'already-revoked' };
    }
}

const mapSessionRow = (row: SessionRow): CustomerSessionRecord => ({
    sessionId: row.session_id,
    userId: row.user_id,
    customerId: row.customer_id,
    userSecurityEpoch: row.user_security_epoch,
    createdAtMs: row.created_at_ms,
    lastActivityAtMs: row.last_activity_at_ms,
    idleTimeoutMs: row.idle_timeout_ms,
    idleExpiresAtMs: row.idle_expires_at_ms,
    absoluteExpiresAtMs: row.absolute_expires_at_ms,
    revokedAtMs: row.revoked_at_ms,
    version: row.version,
});

const validateSessionCreation = (session: CustomerSessionCreation): void => {
    if (session.sessionId.length === 0 || session.userId.length === 0 || session.customerId.length === 0) {
        throw new TypeError('Customer session identifiers are invalid.');
    }

    validateTimestamp(session.createdAtMs, 'Session creation timestamp');
    validateTimestamp(session.absoluteExpiresAtMs, 'Session absolute expiry');

    if (!Number.isSafeInteger(session.idleTimeoutMs) || session.idleTimeoutMs < 1) {
        throw new TypeError('Session idle timeout is invalid.');
    }

    if (session.absoluteExpiresAtMs <= session.createdAtMs) {
        throw new TypeError('Session absolute expiry must follow creation.');
    }
};

const validateTimestamp = (timestamp: number, label: string): void => {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
        throw new TypeError(`${label} is invalid.`);
    }
};

const addDurationClamped = (timestamp: number, durationMs: number): number =>
    timestamp > Number.MAX_SAFE_INTEGER - durationMs ? Number.MAX_SAFE_INTEGER : timestamp + durationMs;
