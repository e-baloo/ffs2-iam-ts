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
    CustomerSessionCreation,
    CustomerSessionRecord,
    CustomerRefreshFamilyCreation,
    CustomerRefreshFamilyCreationOutcome,
    CustomerRefreshCredentialRotation,
    CustomerRefreshCredentialRotationOutcome,
    SessionActivityOutcome,
    SessionRevocationOutcome,
    SessionRepositoryPort,
} from '../../../application/ports/SessionRepositoryPort';

type SessionCoreRow = {
    readonly session_id: string;
    readonly user_id: string;
    readonly customer_id: string;
    readonly user_security_epoch: number;
    readonly created_at_ms: number;
    readonly last_activity_at_ms: number;
    readonly idle_timeout_ms: number;
    readonly idle_expires_at_ms: number;
    readonly absolute_expires_at_ms: number;
    readonly authentication_connection_id: string | null;
    readonly revoked_at_ms: number | null;
    readonly version: number;
};

type SessionRow = SessionCoreRow & {
    readonly authn_proof_version: number | null;
    readonly authn_proof_method: string | null;
    readonly authn_proof_uv: number | null;
    readonly authn_authenticated_at_ms: number | null;
    readonly authn_timestamp_precision_ms: number | null;
};

type SessionWithUserRow = SessionRow & {
    readonly user_status: 'active' | 'suspended' | 'deleted';
    readonly current_user_security_epoch: number;
};

type SessionWithUserContextRow = SessionCoreRow & {
    readonly user_status: 'active' | 'suspended' | 'deleted';
    readonly current_user_security_epoch: number;
    readonly customer_status: 'active' | 'suspended' | 'deleted';
    readonly membership_status: 'active' | 'suspended' | 'deleted';
};

type RefreshCredentialRow = SessionRow & {
    readonly family_id: string;
    readonly family_created_at_ms: number;
    readonly family_absolute_expires_at_ms: number;
    readonly family_revoked_at_ms: number | null;
    readonly family_version: number;
    readonly credential_issued_at_ms: number;
    readonly credential_expires_at_ms: number;
    readonly credential_consumed_at_ms: number | null;
    readonly user_status: 'active' | 'suspended' | 'deleted';
    readonly current_user_security_epoch: number;
    readonly customer_status: 'active' | 'suspended' | 'deleted';
    readonly membership_status: 'active' | 'suspended' | 'deleted';
};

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
                    absolute_expires_at_ms,
                    authentication_connection_id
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
                session.authenticationConnectionId,
                session.customerId,
                session.userId
            );

        if (result.changes === 1 && session.authenticationEvidence !== null) {
            this.connection
                .prepare(`
                    INSERT INTO session_authentication_evidence (
                        session_id,
                        proof_version,
                        proof_method,
                        proof_user_verified,
                        authenticated_at_ms,
                        timestamp_precision_ms
                    ) VALUES (?, ?, ?, ?, ?, ?)
                `)
                .run(
                    session.sessionId,
                    session.authenticationEvidence.proof.version,
                    session.authenticationEvidence.proof.method,
                    session.authenticationEvidence.proof.uv ? 1 : 0,
                    session.authenticationEvidence.proof.authenticated_at_ms,
                    session.authenticationEvidence.timestampPrecisionMs
                );
        }

        return result.changes === 1;
    }

    findCustomerSession(sessionId: string): CustomerSessionRecord | undefined {
        const row = this.connection
            .prepare(`
                SELECT sessions.*,
                    evidence.proof_version AS authn_proof_version,
                    evidence.proof_method AS authn_proof_method,
                    evidence.proof_user_verified AS authn_proof_uv,
                    evidence.authenticated_at_ms AS authn_authenticated_at_ms,
                    evidence.timestamp_precision_ms AS authn_timestamp_precision_ms
                FROM sessions
                LEFT JOIN session_authentication_evidence AS evidence
                    ON evidence.session_id = sessions.session_id
                WHERE sessions.session_id = ?
            `)
            .get(sessionId) as SessionRow | undefined;

        return row === undefined ? undefined : mapSessionRow(row);
    }

    recordAuthorizedActivity(sessionId: string, nowMs: number): SessionActivityOutcome {
        validateTimestamp(nowMs, 'Session activity timestamp');

        const row = this.connection
            .prepare(`
                SELECT
                    sessions.*,
                    evidence.proof_version AS authn_proof_version,
                    evidence.proof_method AS authn_proof_method,
                    evidence.proof_user_verified AS authn_proof_uv,
                    evidence.authenticated_at_ms AS authn_authenticated_at_ms,
                    evidence.timestamp_precision_ms AS authn_timestamp_precision_ms,
                    users.status AS user_status,
                    users.security_epoch AS current_user_security_epoch
                FROM sessions
                LEFT JOIN session_authentication_evidence AS evidence
                    ON evidence.session_id = sessions.session_id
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
            this.connection
                .prepare(`
                    UPDATE refresh_families
                    SET revoked_at_ms = ?, version = version + 1
                    WHERE session_id = ? AND revoked_at_ms IS NULL
                `)
                .run(revokedAtMs, sessionId);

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

    revokeActiveSessionsForUser(query: Readonly<{ userId: string; revokedAtMs: number }>): readonly string[] {
        if (typeof query?.userId !== 'string' || query.userId.length === 0) {
            throw new TypeError('User session revocation query is invalid.');
        }

        const sessions = this.connection
            .prepare('SELECT session_id, customer_id FROM sessions WHERE user_id = ? AND revoked_at_ms IS NULL ORDER BY session_id')
            .all(query.userId) as readonly { readonly session_id: string; readonly customer_id: string }[];
        const revokedCustomers: string[] = [];

        for (const session of sessions) {
            if (this.revokeCustomerSession(session.session_id, query.revokedAtMs).status === 'revoked') {
                revokedCustomers.push(session.customer_id);
            }
        }

        return Object.freeze(revokedCustomers);
    }

    revokeActiveCustomerSessionsForUserInCustomer(
        query: Readonly<{ userId: string; customerId: string; revokedAtMs: number }>
    ): number {
        if (typeof query?.userId !== 'string' || query.userId.length === 0 || typeof query.customerId !== 'string') {
            throw new TypeError('Customer session revocation query is invalid.');
        }

        const sessionIds = this.connection
            .prepare('SELECT session_id FROM sessions WHERE user_id = ? AND customer_id = ? AND revoked_at_ms IS NULL')
            .all(query.userId, query.customerId) as readonly { readonly session_id: string }[];
        let revoked = 0;

        // Reuses the single-session revocation, so a session that cannot be revoked fails the whole transaction.
        for (const { session_id: sessionId } of sessionIds) {
            if (this.revokeCustomerSession(sessionId, query.revokedAtMs).status === 'revoked') {
                revoked += 1;
            }
        }

        return revoked;
    }

    revokePriorCustomerSessionsForUser(userId: string, throughSecurityEpoch: number, revokedAtMs: number): void {
        if (
            userId.length === 0 ||
            !Number.isSafeInteger(throughSecurityEpoch) ||
            throughSecurityEpoch < 0
        ) {
            throw new TypeError('Customer session switch context is invalid.');
        }
        validateTimestamp(revokedAtMs, 'Customer session switch timestamp');

        this.connection
            .prepare(`
                UPDATE refresh_families
                SET revoked_at_ms = ?, version = version + 1
                WHERE revoked_at_ms IS NULL
                    AND created_at_ms <= ?
                    AND session_id IN (
                        SELECT session_id FROM sessions
                        WHERE user_id = ? AND user_security_epoch <= ?
                    )
            `)
            .run(revokedAtMs, revokedAtMs, userId, throughSecurityEpoch);

        this.connection
            .prepare(`
                UPDATE sessions
                SET revoked_at_ms = ?, version = version + 1
                WHERE user_id = ?
                    AND user_security_epoch <= ?
                    AND revoked_at_ms IS NULL
                    AND created_at_ms <= ?
            `)
            .run(revokedAtMs, userId, throughSecurityEpoch, revokedAtMs);
    }

    createCustomerRefreshFamily(
        input: CustomerRefreshFamilyCreation
    ): CustomerRefreshFamilyCreationOutcome {
        validateTimestamp(input.nowMs, 'Refresh family creation timestamp');
        validatePositiveDuration(input.credentialLifetimeMs, 'Refresh credential lifetime');
        validateRefreshDigest(input.initialCredentialDigest);

        const session = this.connection
            .prepare(`
                SELECT sessions.*,
                    users.status AS user_status,
                    users.security_epoch AS current_user_security_epoch,
                    customer_refs.status AS customer_status,
                    customer_memberships.status AS membership_status
                FROM sessions
                INNER JOIN users ON users.user_id = sessions.user_id
                INNER JOIN customer_memberships
                    ON customer_memberships.user_id = sessions.user_id
                    AND customer_memberships.customer_id = sessions.customer_id
                INNER JOIN customer_refs ON customer_refs.customer_id = sessions.customer_id
                WHERE sessions.session_id = ?
                    AND sessions.revoked_at_ms IS NULL
                    AND users.status = 'active'
                    AND users.security_epoch = sessions.user_security_epoch
                    AND customer_refs.status = 'active'
                    AND customer_memberships.status = 'active'
        `)
            .get(input.sessionId) as SessionWithUserContextRow | undefined;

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
                INSERT OR IGNORE INTO refresh_families (
                    family_id, session_id, created_at_ms, absolute_expires_at_ms
                ) VALUES (?, ?, ?, ?)
            `)
            .run(input.familyId, input.sessionId, input.nowMs, session.absolute_expires_at_ms);

        if (familyInsert.changes !== 1) {
            return { status: 'session-unavailable' };
        }

        this.connection
            .prepare(`
                INSERT INTO refresh_credentials (
                    credential_digest, family_id, issued_at_ms, expires_at_ms
                ) VALUES (?, ?, ?, ?)
            `)
            .run(input.initialCredentialDigest, input.familyId, input.nowMs, credentialExpiresAtMs);

        return { status: 'created', credentialExpiresAtMs };
    }

    findCustomerRefreshCredentialSession(input: {
        readonly credentialDigest: CustomerRefreshCredentialRotation['currentCredentialDigest'];
        readonly nowMs: number;
    }): CustomerSessionRecord | undefined {
        validateTimestamp(input.nowMs, 'Refresh credential preflight timestamp');
        validateRefreshDigest(input.credentialDigest);

        const row = this.connection
            .prepare(`
                SELECT
                    sessions.*,
                    evidence.proof_version AS authn_proof_version,
                    evidence.proof_method AS authn_proof_method,
                    evidence.proof_user_verified AS authn_proof_uv,
                    evidence.authenticated_at_ms AS authn_authenticated_at_ms,
                    evidence.timestamp_precision_ms AS authn_timestamp_precision_ms
                FROM refresh_credentials
                INNER JOIN refresh_families ON refresh_families.family_id = refresh_credentials.family_id
                INNER JOIN sessions ON sessions.session_id = refresh_families.session_id
                LEFT JOIN session_authentication_evidence AS evidence
                    ON evidence.session_id = sessions.session_id
                INNER JOIN users ON users.user_id = sessions.user_id
                INNER JOIN customer_refs ON customer_refs.customer_id = sessions.customer_id
                INNER JOIN customer_memberships
                    ON customer_memberships.user_id = sessions.user_id
                    AND customer_memberships.customer_id = sessions.customer_id
                WHERE refresh_credentials.credential_digest = ?
                    AND refresh_credentials.consumed_at_ms IS NULL
                    AND refresh_credentials.issued_at_ms <= ?
                    AND refresh_credentials.expires_at_ms > ?
                    AND refresh_families.created_at_ms <= ?
                    AND refresh_families.absolute_expires_at_ms > ?
                    AND refresh_families.revoked_at_ms IS NULL
                    AND sessions.created_at_ms <= ?
                    AND sessions.revoked_at_ms IS NULL
                    AND sessions.absolute_expires_at_ms > ?
                    AND sessions.idle_expires_at_ms > ?
                    AND users.status = 'active'
                    AND users.security_epoch = sessions.user_security_epoch
                    AND customer_refs.status = 'active'
                    AND customer_memberships.status = 'active'
                    AND evidence.session_id IS NOT NULL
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
            ) as SessionRow | undefined;

        return row === undefined ? undefined : mapSessionRow(row);
    }

    rotateCustomerRefreshCredential(
        input: CustomerRefreshCredentialRotation
    ): CustomerRefreshCredentialRotationOutcome {
        validateTimestamp(input.nowMs, 'Refresh credential rotation timestamp');
        validatePositiveDuration(input.credentialLifetimeMs, 'Refresh credential lifetime');
        validateTimestamp(input.accessTokenIssuedAtMs, 'Refresh access-token issue time');
        validateTimestamp(input.accessTokenExpiresAtMs, 'Refresh access-token expiry');
        validateRefreshDigest(input.currentCredentialDigest);
        validateRefreshDigest(input.nextCredentialDigest);

        if (input.currentCredentialDigest === input.nextCredentialDigest) {
            throw new TypeError('Successor refresh credential must differ from its predecessor.');
        }

        const row = this.connection
            .prepare(`
                SELECT
                    sessions.*,
                    evidence.proof_version AS authn_proof_version,
                    evidence.proof_method AS authn_proof_method,
                    evidence.proof_user_verified AS authn_proof_uv,
                    evidence.authenticated_at_ms AS authn_authenticated_at_ms,
                    evidence.timestamp_precision_ms AS authn_timestamp_precision_ms,
                    refresh_families.family_id,
                    refresh_families.created_at_ms AS family_created_at_ms,
                    refresh_families.absolute_expires_at_ms AS family_absolute_expires_at_ms,
                    refresh_families.revoked_at_ms AS family_revoked_at_ms,
                    refresh_families.version AS family_version,
                    refresh_credentials.issued_at_ms AS credential_issued_at_ms,
                    refresh_credentials.expires_at_ms AS credential_expires_at_ms,
                    refresh_credentials.consumed_at_ms AS credential_consumed_at_ms,
                    users.status AS user_status,
                    users.security_epoch AS current_user_security_epoch,
                    customer_refs.status AS customer_status,
                    customer_memberships.status AS membership_status
                FROM refresh_credentials
                INNER JOIN refresh_families ON refresh_families.family_id = refresh_credentials.family_id
                INNER JOIN sessions ON sessions.session_id = refresh_families.session_id
                LEFT JOIN session_authentication_evidence AS evidence
                    ON evidence.session_id = sessions.session_id
                INNER JOIN users ON users.user_id = sessions.user_id
                INNER JOIN customer_refs ON customer_refs.customer_id = sessions.customer_id
                INNER JOIN customer_memberships
                    ON customer_memberships.user_id = sessions.user_id
                    AND customer_memberships.customer_id = sessions.customer_id
                WHERE refresh_credentials.credential_digest = ?
            `)
            .get(input.currentCredentialDigest) as RefreshCredentialRow | undefined;

        if (row === undefined) {
            return { status: 'credential-unavailable' };
        }

        if (row.credential_consumed_at_ms !== null) {
            if (input.nowMs < row.created_at_ms || input.nowMs < row.family_created_at_ms) {
                throw new TypeError('Refresh replay timestamp precedes session creation.');
            }

            this.connection
                .prepare(`
                    UPDATE refresh_families
                    SET revoked_at_ms = ?, version = version + 1
                    WHERE family_id = ? AND revoked_at_ms IS NULL AND created_at_ms <= ?
                `)
                .run(input.nowMs, row.family_id, input.nowMs);
            this.connection
                .prepare(`
                    UPDATE sessions
                    SET revoked_at_ms = ?, version = version + 1
                    WHERE session_id = ? AND revoked_at_ms IS NULL AND created_at_ms <= ?
                `)
                .run(input.nowMs, row.session_id, input.nowMs);

            return { status: 'replay-detected', userId: row.user_id, customerId: row.customer_id };
        }

        if (
            input.nowMs < row.created_at_ms ||
            input.nowMs < row.family_created_at_ms ||
            input.nowMs < row.credential_issued_at_ms ||
            row.family_revoked_at_ms !== null ||
            row.revoked_at_ms !== null ||
            row.user_status !== 'active' ||
            row.current_user_security_epoch !== row.user_security_epoch ||
            row.customer_status !== 'active' ||
            row.membership_status !== 'active' ||
            input.nowMs >= row.credential_expires_at_ms ||
            input.nowMs >= row.family_absolute_expires_at_ms ||
            input.nowMs >= row.absolute_expires_at_ms ||
            input.nowMs >= row.idle_expires_at_ms ||
            input.accessTokenExpiresAtMs <= input.nowMs ||
            input.accessTokenIssuedAtMs < row.created_at_ms ||
            input.accessTokenIssuedAtMs > input.nowMs ||
            input.accessTokenExpiresAtMs - input.accessTokenIssuedAtMs > 60 * 60 * 1_000 ||
            input.accessTokenExpiresAtMs > row.absolute_expires_at_ms ||
            input.accessTokenExpiresAtMs > row.idle_expires_at_ms ||
            row.authn_proof_version === null ||
            row.authn_proof_method === null ||
            row.authn_proof_uv === null ||
            row.authn_authenticated_at_ms === null ||
            row.authn_timestamp_precision_ms === null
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
                UPDATE refresh_credentials
                SET consumed_at_ms = ?, replaced_by_digest = ?
                WHERE credential_digest = ? AND consumed_at_ms IS NULL AND expires_at_ms > ?
            `)
            .run(input.nowMs, input.nextCredentialDigest, input.currentCredentialDigest, input.nowMs);

        if (consume.changes !== 1) {
            return { status: 'credential-unavailable' };
        }

        const updateFamily = this.connection
            .prepare(`
                UPDATE refresh_families
                SET version = version + 1
                WHERE family_id = ? AND version = ? AND revoked_at_ms IS NULL
            `)
            .run(row.family_id, row.family_version);

        if (updateFamily.changes !== 1) {
            throw new Error('Refresh family changed during serialized rotation.');
        }

        this.connection
            .prepare(`
                INSERT INTO refresh_credentials (
                    credential_digest, family_id, issued_at_ms, expires_at_ms
                ) VALUES (?, ?, ?, ?)
            `)
            .run(input.nextCredentialDigest, row.family_id, input.nowMs, credentialExpiresAtMs);

        return {
            status: 'rotated',
            session: mapSessionRow(row),
            credentialExpiresAtMs,
        };
    }
}

const mapSessionRow = (row: SessionRow): CustomerSessionRecord => ({
    sessionId: row.session_id,
    userId: row.user_id,
    customerId: row.customer_id,
    userSecurityEpoch: row.user_security_epoch,
    authenticationConnectionId: row.authentication_connection_id,
    createdAtMs: row.created_at_ms,
    lastActivityAtMs: row.last_activity_at_ms,
    idleTimeoutMs: row.idle_timeout_ms,
    idleExpiresAtMs: row.idle_expires_at_ms,
    absoluteExpiresAtMs: row.absolute_expires_at_ms,
    revokedAtMs: row.revoked_at_ms,
    version: row.version,
    authenticationEvidence: mapAuthenticationEvidence(row),
});

const mapAuthenticationEvidence = (row: SessionRow): CustomerSessionRecord['authenticationEvidence'] => {
    const storedValues = [
        row.authn_proof_version,
        row.authn_proof_method,
        row.authn_proof_uv,
        row.authn_authenticated_at_ms,
        row.authn_timestamp_precision_ms,
    ];
    const allAbsent = storedValues.every(value => value === null);

    if (allAbsent) {
        return null;
    }

    if (storedValues.some(value => value === null)) {
        throw new Error('Persisted session authentication evidence is incomplete.');
    }

    const timestampPrecisionMs = row.authn_timestamp_precision_ms;
    const proof = AuthenticationProofV1Schema.safeParse({
        version: row.authn_proof_version,
        method: row.authn_proof_method,
        uv: row.authn_proof_uv === 1,
        authenticated_at_ms: row.authn_authenticated_at_ms,
    });

    if (
        !proof.success ||
        timestampPrecisionMs === null ||
        !Number.isSafeInteger(timestampPrecisionMs) ||
        timestampPrecisionMs < 1
    ) {
        throw new Error('Persisted session authentication evidence is invalid.');
    }

    return Object.freeze({
        proof: Object.freeze(proof.data),
        timestampPrecisionMs,
    });
};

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

    if (session.authenticationEvidence !== null) {
        const proof = AuthenticationProofV1Schema.safeParse(session.authenticationEvidence.proof);

        if (
            !proof.success ||
            !Number.isSafeInteger(session.authenticationEvidence.timestampPrecisionMs) ||
            session.authenticationEvidence.timestampPrecisionMs < 1
        ) {
            throw new TypeError('Session authentication evidence is invalid.');
        }
    }

    if (
        session.authenticationConnectionId !== null &&
        (session.authenticationConnectionId.length === 0 ||
            session.authenticationConnectionId.length > 128 ||
            session.authenticationConnectionId !== session.authenticationConnectionId.trim())
    ) {
        throw new TypeError('Session authentication connection is invalid.');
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
