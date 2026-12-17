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
import { AuthenticationProofV1Schema } from '../../../application/authentication/AuthenticationProof';
import type {
    OperatorRefreshCredentialRotation,
    OperatorRefreshCredentialRotationOutcome,
    OperatorRefreshFamilyCreation,
    OperatorRefreshFamilyCreationOutcome,
    OperatorSessionActivityOutcome,
    OperatorSessionCreation,
    OperatorSessionRecord,
    OperatorSessionRepositoryPort,
    OperatorSessionRevocationOutcome,
} from '../../../application/ports/OperatorSessionRepositoryPort';

type OperatorSessionRow = {
    readonly session_id: string;
    readonly user_id: string;
    readonly user_security_epoch: number;
    readonly created_at_ms: number;
    readonly last_activity_at_ms: number;
    readonly idle_timeout_ms: number;
    readonly idle_expires_at_ms: number;
    readonly absolute_expires_at_ms: number;
    readonly authentication_connection_id: string;
    readonly proof_version: number;
    readonly proof_method: string;
    readonly proof_user_verified: number;
    readonly authenticated_at_ms: number;
    readonly timestamp_precision_ms: number;
    readonly revoked_at_ms: number | null;
    readonly version: number;
};

type OperatorSessionWithUserRow = OperatorSessionRow & {
    readonly user_status: 'active' | 'suspended' | 'deleted';
    readonly current_user_security_epoch: number;
};

type OperatorRefreshCredentialRow = OperatorSessionWithUserRow & {
    readonly family_id: string;
    readonly family_created_at_ms: number;
    readonly family_absolute_expires_at_ms: number;
    readonly family_revoked_at_ms: number | null;
    readonly family_version: number;
    readonly credential_issued_at_ms: number;
    readonly credential_expires_at_ms: number;
    readonly credential_consumed_at_ms: number | null;
    readonly binding_status: 'active' | 'revoked';
};

const MAX_ACCESS_TOKEN_LIFETIME_MS = 60 * 60 * 1_000;

/** Explicit SQLite mapping for global platform-operator sessions and their refresh families. */
export class SqliteOperatorSessionRepository implements OperatorSessionRepositoryPort {
    constructor(private readonly connection: Database.Database) {}

    createOperatorSession(session: OperatorSessionCreation): boolean {
        validateSessionCreation(session);

        const idleExpiresAtMs = Math.min(
            session.absoluteExpiresAtMs,
            addDurationClamped(session.createdAtMs, session.idleTimeoutMs)
        );
        const evidence = session.authenticationEvidence;
        const result = this.connection
            .prepare(`
                INSERT INTO operator_sessions (
                    session_id,
                    user_id,
                    user_security_epoch,
                    created_at_ms,
                    last_activity_at_ms,
                    idle_timeout_ms,
                    idle_expires_at_ms,
                    absolute_expires_at_ms,
                    authentication_connection_id,
                    proof_version,
                    proof_method,
                    proof_user_verified,
                    authenticated_at_ms,
                    timestamp_precision_ms
                )
                SELECT ?, users.user_id, users.security_epoch, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                FROM users
                INNER JOIN platform_operator_bindings
                    ON platform_operator_bindings.user_id = users.user_id
                WHERE users.user_id = ?
                    AND users.status = 'active'
                    AND platform_operator_bindings.status = 'active'
            `)
            .run(
                session.sessionId,
                session.createdAtMs,
                session.createdAtMs,
                session.idleTimeoutMs,
                idleExpiresAtMs,
                session.absoluteExpiresAtMs,
                session.authenticationConnectionId,
                evidence.proof.version,
                evidence.proof.method,
                evidence.proof.uv ? 1 : 0,
                evidence.proof.authenticated_at_ms,
                evidence.timestampPrecisionMs,
                session.userId
            );

        return result.changes === 1;
    }

    findOperatorSession(sessionId: string): OperatorSessionRecord | undefined {
        const row = this.connection
            .prepare('SELECT * FROM operator_sessions WHERE session_id = ?')
            .get(sessionId) as OperatorSessionRow | undefined;

        return row === undefined ? undefined : mapSessionRow(row);
    }

    recordAuthorizedActivity(sessionId: string, nowMs: number): OperatorSessionActivityOutcome {
        validateTimestamp(nowMs, 'Operator session activity timestamp');

        const row = this.connection
            .prepare(`
                SELECT operator_sessions.*,
                    users.status AS user_status,
                    users.security_epoch AS current_user_security_epoch
                FROM operator_sessions
                INNER JOIN users ON users.user_id = operator_sessions.user_id
                WHERE operator_sessions.session_id = ?
            `)
            .get(sessionId) as OperatorSessionWithUserRow | undefined;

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
        const idleExpiresAtMs = Math.min(row.absolute_expires_at_ms, addDurationClamped(nowMs, row.idle_timeout_ms));
        const result = this.connection
            .prepare(`
                UPDATE operator_sessions
                SET last_activity_at_ms = ?,
                    idle_expires_at_ms = ?,
                    version = version + 1
                WHERE session_id = ?
                    AND version = ?
                    AND revoked_at_ms IS NULL
                    AND EXISTS (
                        SELECT 1 FROM users
                        WHERE users.user_id = operator_sessions.user_id
                            AND users.status = 'active'
                            AND users.security_epoch = operator_sessions.user_security_epoch
                    )
            `)
            .run(lastActivityAtMs, idleExpiresAtMs, sessionId, row.version);

        if (result.changes !== 1) {
            return { status: 'changed-concurrently' };
        }

        return {
            status: 'recorded',
            session: { ...mapSessionRow(row), lastActivityAtMs, idleExpiresAtMs, version: row.version + 1 },
        };
    }

    revokeOperatorSession(sessionId: string, revokedAtMs: number): OperatorSessionRevocationOutcome {
        validateTimestamp(revokedAtMs, 'Operator session revocation timestamp');

        const current = this.connection
            .prepare('SELECT created_at_ms, revoked_at_ms FROM operator_sessions WHERE session_id = ?')
            .get(sessionId) as Pick<OperatorSessionRow, 'created_at_ms' | 'revoked_at_ms'> | undefined;

        if (current === undefined) {
            return { status: 'not-found' };
        }

        if (current.revoked_at_ms !== null) {
            return { status: 'already-revoked' };
        }

        if (current.created_at_ms > revokedAtMs) {
            throw new TypeError('Operator session revocation timestamp precedes session creation.');
        }

        const result = this.connection
            .prepare(`
                UPDATE operator_sessions
                SET revoked_at_ms = ?, version = version + 1
                WHERE session_id = ? AND revoked_at_ms IS NULL AND created_at_ms <= ?
            `)
            .run(revokedAtMs, sessionId, revokedAtMs);

        if (result.changes !== 1) {
            return { status: 'already-revoked' };
        }

        this.connection
            .prepare(`
                UPDATE operator_refresh_families
                SET revoked_at_ms = ?, version = version + 1
                WHERE session_id = ? AND revoked_at_ms IS NULL
            `)
            .run(revokedAtMs, sessionId);

        return { status: 'revoked' };
    }

    revokeActiveOperatorSessionsForUser(query: Readonly<{ userId: string; revokedAtMs: number }>): number {
        if (typeof query?.userId !== 'string' || query.userId.length === 0) {
            throw new TypeError('Operator session revocation query is invalid.');
        }

        const sessionIds = this.connection
            .prepare('SELECT session_id FROM operator_sessions WHERE user_id = ? AND revoked_at_ms IS NULL ORDER BY session_id')
            .all(query.userId) as readonly { readonly session_id: string }[];
        let revoked = 0;

        // Reuses the single-session revocation, so a session that cannot be revoked fails the whole transaction.
        for (const { session_id: sessionId } of sessionIds) {
            if (this.revokeOperatorSession(sessionId, query.revokedAtMs).status === 'revoked') {
                revoked += 1;
            }
        }

        return revoked;
    }

    createOperatorRefreshFamily(input: OperatorRefreshFamilyCreation): OperatorRefreshFamilyCreationOutcome {
        validateTimestamp(input.nowMs, 'Operator refresh family creation timestamp');
        validatePositiveDuration(input.credentialLifetimeMs, 'Operator refresh credential lifetime');
        validateRefreshDigest(input.initialCredentialDigest);

        const session = this.connection
            .prepare(`
                SELECT operator_sessions.*
                FROM operator_sessions
                INNER JOIN users ON users.user_id = operator_sessions.user_id
                INNER JOIN platform_operator_bindings
                    ON platform_operator_bindings.user_id = operator_sessions.user_id
                WHERE operator_sessions.session_id = ?
                    AND operator_sessions.revoked_at_ms IS NULL
                    AND users.status = 'active'
                    AND users.security_epoch = operator_sessions.user_security_epoch
                    AND platform_operator_bindings.status = 'active'
            `)
            .get(input.sessionId) as OperatorSessionRow | undefined;

        if (
            session === undefined ||
            input.nowMs >= session.absolute_expires_at_ms ||
            input.nowMs >= session.idle_expires_at_ms
        ) {
            return { status: 'session-unavailable' };
        }

        const credentialExpiresAtMs = Math.min(
            session.idle_expires_at_ms,
            session.absolute_expires_at_ms,
            addDurationClamped(input.nowMs, input.credentialLifetimeMs)
        );

        if (credentialExpiresAtMs <= input.nowMs) {
            return { status: 'session-unavailable' };
        }

        const familyInsert = this.connection
            .prepare(`
                INSERT OR IGNORE INTO operator_refresh_families (
                    family_id, session_id, created_at_ms, absolute_expires_at_ms
                ) VALUES (?, ?, ?, ?)
            `)
            .run(input.familyId, input.sessionId, input.nowMs, session.absolute_expires_at_ms);

        if (familyInsert.changes !== 1) {
            return { status: 'session-unavailable' };
        }

        this.connection
            .prepare(`
                INSERT INTO operator_refresh_credentials (
                    credential_digest, family_id, issued_at_ms, expires_at_ms
                ) VALUES (?, ?, ?, ?)
            `)
            .run(input.initialCredentialDigest, input.familyId, input.nowMs, credentialExpiresAtMs);

        return { status: 'created', credentialExpiresAtMs };
    }

    findOperatorRefreshCredentialSession(input: {
        readonly credentialDigest: OperatorRefreshCredentialRotation['currentCredentialDigest'];
        readonly nowMs: number;
    }): OperatorSessionRecord | undefined {
        validateTimestamp(input.nowMs, 'Operator refresh credential preflight timestamp');
        validateRefreshDigest(input.credentialDigest);

        const row = this.connection
            .prepare(`
                SELECT operator_sessions.*
                FROM operator_refresh_credentials
                INNER JOIN operator_refresh_families
                    ON operator_refresh_families.family_id = operator_refresh_credentials.family_id
                INNER JOIN operator_sessions ON operator_sessions.session_id = operator_refresh_families.session_id
                INNER JOIN users ON users.user_id = operator_sessions.user_id
                INNER JOIN platform_operator_bindings
                    ON platform_operator_bindings.user_id = operator_sessions.user_id
                WHERE operator_refresh_credentials.credential_digest = ?
                    AND operator_refresh_credentials.consumed_at_ms IS NULL
                    AND operator_refresh_credentials.issued_at_ms <= ?
                    AND operator_refresh_credentials.expires_at_ms > ?
                    AND operator_refresh_families.created_at_ms <= ?
                    AND operator_refresh_families.absolute_expires_at_ms > ?
                    AND operator_refresh_families.revoked_at_ms IS NULL
                    AND operator_sessions.created_at_ms <= ?
                    AND operator_sessions.revoked_at_ms IS NULL
                    AND operator_sessions.absolute_expires_at_ms > ?
                    AND operator_sessions.idle_expires_at_ms > ?
                    AND users.status = 'active'
                    AND users.security_epoch = operator_sessions.user_security_epoch
                    AND platform_operator_bindings.status = 'active'
            `)
            .get(
                input.credentialDigest,
                input.nowMs,
                input.nowMs,
                input.nowMs,
                input.nowMs,
                input.nowMs,
                input.nowMs,
                input.nowMs
            ) as OperatorSessionRow | undefined;

        return row === undefined ? undefined : mapSessionRow(row);
    }

    rotateOperatorRefreshCredential(input: OperatorRefreshCredentialRotation): OperatorRefreshCredentialRotationOutcome {
        validateTimestamp(input.nowMs, 'Operator refresh credential rotation timestamp');
        validatePositiveDuration(input.credentialLifetimeMs, 'Operator refresh credential lifetime');
        validateTimestamp(input.accessTokenIssuedAtMs, 'Operator refresh access-token issue time');
        validateTimestamp(input.accessTokenExpiresAtMs, 'Operator refresh access-token expiry');
        validateRefreshDigest(input.currentCredentialDigest);
        validateRefreshDigest(input.nextCredentialDigest);

        if (input.currentCredentialDigest === input.nextCredentialDigest) {
            throw new TypeError('Successor refresh credential must differ from its predecessor.');
        }

        const row = this.connection
            .prepare(`
                SELECT
                    operator_sessions.*,
                    operator_refresh_families.family_id,
                    operator_refresh_families.created_at_ms AS family_created_at_ms,
                    operator_refresh_families.absolute_expires_at_ms AS family_absolute_expires_at_ms,
                    operator_refresh_families.revoked_at_ms AS family_revoked_at_ms,
                    operator_refresh_families.version AS family_version,
                    operator_refresh_credentials.issued_at_ms AS credential_issued_at_ms,
                    operator_refresh_credentials.expires_at_ms AS credential_expires_at_ms,
                    operator_refresh_credentials.consumed_at_ms AS credential_consumed_at_ms,
                    users.status AS user_status,
                    users.security_epoch AS current_user_security_epoch,
                    platform_operator_bindings.status AS binding_status
                FROM operator_refresh_credentials
                INNER JOIN operator_refresh_families
                    ON operator_refresh_families.family_id = operator_refresh_credentials.family_id
                INNER JOIN operator_sessions ON operator_sessions.session_id = operator_refresh_families.session_id
                INNER JOIN users ON users.user_id = operator_sessions.user_id
                INNER JOIN platform_operator_bindings
                    ON platform_operator_bindings.user_id = operator_sessions.user_id
                WHERE operator_refresh_credentials.credential_digest = ?
            `)
            .get(input.currentCredentialDigest) as OperatorRefreshCredentialRow | undefined;

        if (row === undefined) {
            return { status: 'credential-unavailable' };
        }

        if (row.credential_consumed_at_ms !== null) {
            if (input.nowMs < row.created_at_ms || input.nowMs < row.family_created_at_ms) {
                throw new TypeError('Operator refresh replay timestamp precedes session creation.');
            }

            this.connection
                .prepare(`
                    UPDATE operator_refresh_families
                    SET revoked_at_ms = ?, version = version + 1
                    WHERE family_id = ? AND revoked_at_ms IS NULL AND created_at_ms <= ?
                `)
                .run(input.nowMs, row.family_id, input.nowMs);
            this.connection
                .prepare(`
                    UPDATE operator_sessions
                    SET revoked_at_ms = ?, version = version + 1
                    WHERE session_id = ? AND revoked_at_ms IS NULL AND created_at_ms <= ?
                `)
                .run(input.nowMs, row.session_id, input.nowMs);

            return { status: 'replay-detected', userId: row.user_id };
        }

        if (
            input.nowMs < row.created_at_ms ||
            input.nowMs < row.family_created_at_ms ||
            input.nowMs < row.credential_issued_at_ms ||
            row.family_revoked_at_ms !== null ||
            row.revoked_at_ms !== null ||
            row.user_status !== 'active' ||
            row.current_user_security_epoch !== row.user_security_epoch ||
            row.binding_status !== 'active' ||
            input.nowMs >= row.credential_expires_at_ms ||
            input.nowMs >= row.family_absolute_expires_at_ms ||
            input.nowMs >= row.absolute_expires_at_ms ||
            input.nowMs >= row.idle_expires_at_ms ||
            input.accessTokenExpiresAtMs <= input.nowMs ||
            input.accessTokenIssuedAtMs < row.created_at_ms ||
            input.accessTokenIssuedAtMs > input.nowMs ||
            input.accessTokenExpiresAtMs - input.accessTokenIssuedAtMs > MAX_ACCESS_TOKEN_LIFETIME_MS ||
            input.accessTokenExpiresAtMs > row.absolute_expires_at_ms ||
            input.accessTokenExpiresAtMs > row.idle_expires_at_ms
        ) {
            return { status: 'credential-unavailable' };
        }

        const credentialExpiresAtMs = Math.min(
            row.family_absolute_expires_at_ms,
            row.absolute_expires_at_ms,
            row.idle_expires_at_ms,
            addDurationClamped(input.nowMs, input.credentialLifetimeMs)
        );

        if (credentialExpiresAtMs <= input.nowMs) {
            return { status: 'credential-unavailable' };
        }

        const consume = this.connection
            .prepare(`
                UPDATE operator_refresh_credentials
                SET consumed_at_ms = ?, replaced_by_digest = ?
                WHERE credential_digest = ? AND consumed_at_ms IS NULL AND expires_at_ms > ?
            `)
            .run(input.nowMs, input.nextCredentialDigest, input.currentCredentialDigest, input.nowMs);

        if (consume.changes !== 1) {
            return { status: 'credential-unavailable' };
        }

        const updateFamily = this.connection
            .prepare(`
                UPDATE operator_refresh_families
                SET version = version + 1
                WHERE family_id = ? AND version = ? AND revoked_at_ms IS NULL
            `)
            .run(row.family_id, row.family_version);

        if (updateFamily.changes !== 1) {
            throw new Error('Operator refresh family changed during serialized rotation.');
        }

        this.connection
            .prepare(`
                INSERT INTO operator_refresh_credentials (
                    credential_digest, family_id, issued_at_ms, expires_at_ms
                ) VALUES (?, ?, ?, ?)
            `)
            .run(input.nextCredentialDigest, row.family_id, input.nowMs, credentialExpiresAtMs);

        return { status: 'rotated', session: mapSessionRow(row), credentialExpiresAtMs };
    }
}

const mapSessionRow = (row: OperatorSessionRow): OperatorSessionRecord => {
    const proof = AuthenticationProofV1Schema.safeParse({
        version: row.proof_version,
        method: row.proof_method,
        uv: row.proof_user_verified === 1,
        authenticated_at_ms: row.authenticated_at_ms,
    });

    if (!proof.success || !Number.isSafeInteger(row.timestamp_precision_ms) || row.timestamp_precision_ms < 1) {
        throw new Error('Persisted operator session authentication evidence is invalid.');
    }

    return {
        sessionId: row.session_id,
        userId: row.user_id,
        userSecurityEpoch: row.user_security_epoch,
        authenticationConnectionId: row.authentication_connection_id,
        createdAtMs: row.created_at_ms,
        lastActivityAtMs: row.last_activity_at_ms,
        idleTimeoutMs: row.idle_timeout_ms,
        idleExpiresAtMs: row.idle_expires_at_ms,
        absoluteExpiresAtMs: row.absolute_expires_at_ms,
        revokedAtMs: row.revoked_at_ms,
        version: row.version,
        authenticationEvidence: Object.freeze({
            proof: Object.freeze(proof.data),
            timestampPrecisionMs: row.timestamp_precision_ms,
        }),
    };
};

const validateSessionCreation = (session: OperatorSessionCreation): void => {
    if (session.sessionId.length === 0 || session.userId.length === 0) {
        throw new TypeError('Operator session identifiers are invalid.');
    }

    validateTimestamp(session.createdAtMs, 'Operator session creation timestamp');
    validateTimestamp(session.absoluteExpiresAtMs, 'Operator session absolute expiry');

    if (!Number.isSafeInteger(session.idleTimeoutMs) || session.idleTimeoutMs < 1) {
        throw new TypeError('Operator session idle timeout is invalid.');
    }

    if (session.absoluteExpiresAtMs <= session.createdAtMs) {
        throw new TypeError('Operator session absolute expiry must follow creation.');
    }

    const proof = AuthenticationProofV1Schema.safeParse(session.authenticationEvidence?.proof);

    if (
        !proof.success ||
        !Number.isSafeInteger(session.authenticationEvidence.timestampPrecisionMs) ||
        session.authenticationEvidence.timestampPrecisionMs < 1
    ) {
        throw new TypeError('Operator session authentication evidence is invalid.');
    }

    if (
        typeof session.authenticationConnectionId !== 'string' ||
        session.authenticationConnectionId.length === 0 ||
        session.authenticationConnectionId.length > 128 ||
        session.authenticationConnectionId !== session.authenticationConnectionId.trim()
    ) {
        throw new TypeError('Operator session authentication connection is invalid.');
    }
};

const validateTimestamp = (timestamp: number, label: string): void => {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
        throw new TypeError(`${label} is invalid.`);
    }
};

const validatePositiveDuration = (duration: number, label: string): void => {
    if (!Number.isSafeInteger(duration) || duration < 1) {
        throw new TypeError(`${label} is invalid.`);
    }
};

const validateRefreshDigest = (digest: string): void => {
    if (!/^[0-9a-f]{64}$/.test(digest)) {
        throw new TypeError('Refresh credential digest is invalid.');
    }
};

const addDurationClamped = (timestamp: number, durationMs: number): number =>
    timestamp > Number.MAX_SAFE_INTEGER - durationMs ? Number.MAX_SAFE_INTEGER : timestamp + durationMs;
