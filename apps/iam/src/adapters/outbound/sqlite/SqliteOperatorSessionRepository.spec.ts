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

import Database from 'better-sqlite3';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { OperatorSessionCreation } from '../../../application/ports/OperatorSessionRepositoryPort';
import type { RefreshCredentialDigest } from '../../../types/RefreshCredentialDigest';
import { SqliteApplicationRuntime } from './SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from './SqliteMigrations';
import { SqliteMigrationRunner } from './SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from './SqliteUnitOfWorkAdapter';

const digest = (character: string) => character.repeat(64) as RefreshCredentialDigest;
const session: OperatorSessionCreation = {
    sessionId: 'operator-session-1',
    userId: 'operator',
    createdAtMs: 1_000,
    idleTimeoutMs: 1_000,
    absoluteExpiresAtMs: 3_000,
    authenticationConnectionId: 'operator-connection',
    authenticationEvidence: {
        proof: { version: 1, method: 'webauthn', uv: true, authenticated_at_ms: 900 },
        timestampPrecisionMs: 1_000,
    },
};

describe('SQLite operator session repository', () => {
    it('creates a session only for an active User with an active operator binding, keeping the evidence', () => {
        withRuntime((runtime, { sql, count }) => {
            runtime.runInTransaction(transaction => {
                expect(transaction.operatorSessions.createOperatorSession(session)).toBe(true);
                expect(transaction.operatorSessions.createOperatorSession({ ...session, sessionId: 's-plain', userId: 'plain' })).toBe(false);
                expect(transaction.operatorSessions.createOperatorSession({ ...session, sessionId: 's-ghost', userId: 'ghost' })).toBe(false);
                expect(transaction.operatorSessions.findOperatorSession(session.sessionId)).toMatchObject({
                    userId: 'operator',
                    userSecurityEpoch: 0,
                    idleExpiresAtMs: 2_000,
                    absoluteExpiresAtMs: 3_000,
                    authenticationConnectionId: 'operator-connection',
                    authenticationEvidence: { proof: { uv: true, authenticated_at_ms: 900 }, timestampPrecisionMs: 1_000 },
                    revokedAtMs: null,
                    version: 0,
                });
                expect(transaction.operatorSessions.findOperatorSession('s-plain')).toBeUndefined();
            });

            expect(count('sessions')).toBe(0);
            expect(() => runtime.runInTransaction(t => t.operatorSessions.createOperatorSession(session))).toThrow();
        });
    });

    it('rejects malformed creations before touching the database', () => {
        withRuntime((runtime, { sql, count }) => {
            runtime.runInTransaction(transaction => {
                const repository = transaction.operatorSessions;

                expect(() => repository.createOperatorSession({ ...session, sessionId: '' })).toThrow(TypeError);
                expect(() => repository.createOperatorSession({ ...session, idleTimeoutMs: 0 })).toThrow(TypeError);
                expect(() => repository.createOperatorSession({ ...session, absoluteExpiresAtMs: 1_000 })).toThrow(TypeError);
                expect(() => repository.createOperatorSession({ ...session, authenticationConnectionId: ' x' })).toThrow(TypeError);
                expect(() =>
                    repository.createOperatorSession({
                        ...session,
                        authenticationEvidence: {
                            proof: { version: 1, method: 'webauthn', uv: false, authenticated_at_ms: 900 } as never,
                            timestampPrecisionMs: 1_000,
                        },
                    })
                ).toThrow(TypeError);
            });
        });
    });

    it('moves the idle deadline only when a refresh rotates, up to the absolute deadline', () => {
        withRuntime((runtime, { sql }) => {
            const family = (sessionId: string, credential: string) =>
                runtime.runInTransaction(t =>
                    t.operatorSessions.createOperatorRefreshFamily({
                        familyId: `family-${sessionId}`,
                        sessionId,
                        initialCredentialDigest: digest(credential),
                        nowMs: 1_000,
                        credentialLifetimeMs: 10_000,
                    })
                );
            const rotate = (current: string, next: string, nowMs: number, expiresAtMs = nowMs + 1_000) =>
                runtime.runInTransaction(t =>
                    t.operatorSessions.rotateOperatorRefreshCredential({
                        currentCredentialDigest: digest(current),
                        nextCredentialDigest: digest(next),
                        nowMs,
                        credentialLifetimeMs: 10_000,
                        accessTokenIssuedAtMs: nowMs,
                        accessTokenExpiresAtMs: expiresAtMs,
                    })
                );

            runtime.runInTransaction(t => t.operatorSessions.createOperatorSession(session));
            family(session.sessionId, 'a');

            // Reading the session or its refresh credential never advances the idle deadline.
            runtime.runInTransaction(t => {
                t.operatorSessions.findOperatorSession(session.sessionId);
                t.operatorSessions.findOperatorRefreshCredentialSession({ credentialDigest: digest('a'), nowMs: 1_500 });
            });
            expect(runtime.runInTransaction(t => t.operatorSessions.findOperatorSession(session.sessionId))).toMatchObject({
                lastActivityAtMs: 1_000,
                idleExpiresAtMs: 2_000,
                version: 0,
            });

            expect(rotate('a', 'b', 1_500)).toMatchObject({
                status: 'rotated',
                session: { lastActivityAtMs: 1_500, idleExpiresAtMs: 2_500, version: 1 },
                credentialExpiresAtMs: 2_500,
            });
            expect(rotate('b', 'c', 2_000, 3_000)).toMatchObject({
                status: 'rotated',
                session: { lastActivityAtMs: 2_000, idleExpiresAtMs: 3_000, version: 2 },
            });
            expect(rotate('c', 'd', 3_000)).toEqual({ status: 'credential-unavailable' });

            runtime.runInTransaction(t => t.operatorSessions.createOperatorSession({ ...session, sessionId: 'idle', idleTimeoutMs: 100 }));
            family('idle', '1');
            expect(rotate('1', 'e', 1_200)).toEqual({ status: 'credential-unavailable' });

            runtime.runInTransaction(t => t.operatorSessions.createOperatorSession({ ...session, sessionId: 'epoch' }));
            family('epoch', '2');
            sql("UPDATE users SET security_epoch = 1 WHERE user_id = 'operator'");
            expect(rotate('2', 'f', 1_200)).toEqual({ status: 'credential-unavailable' });

            sql("UPDATE users SET security_epoch = 0, status = 'suspended' WHERE user_id = 'operator'");
            expect(rotate('2', 'f', 1_200)).toEqual({ status: 'credential-unavailable' });

            sql("UPDATE users SET status = 'active' WHERE user_id = 'operator'");
            runtime.runInTransaction(t => t.operatorSessions.revokeOperatorSession('epoch', 1_300));
            expect(rotate('2', 'f', 1_400)).toEqual({ status: 'credential-unavailable' });
        });
    });

    it('revokes one session once together with its refresh family, and every session of a User', () => {
        withRuntime((runtime, { sql, count }) => {
            runtime.runInTransaction(transaction => {
                const repository = transaction.operatorSessions;
                repository.createOperatorSession(session);
                repository.createOperatorSession({ ...session, sessionId: 'second' });
                expect(
                    repository.createOperatorRefreshFamily({
                        familyId: 'family-1',
                        sessionId: session.sessionId,
                        initialCredentialDigest: digest('a'),
                        nowMs: 1_000,
                        credentialLifetimeMs: 500,
                    })
                ).toEqual({ status: 'created', credentialExpiresAtMs: 1_500 });

                expect(repository.revokeOperatorSession(session.sessionId, 1_100)).toEqual({ status: 'revoked' });
                expect(repository.revokeOperatorSession(session.sessionId, 1_200)).toEqual({ status: 'already-revoked' });
                expect(repository.revokeOperatorSession('missing', 1_200)).toEqual({ status: 'not-found' });
                expect(() => repository.revokeOperatorSession('second', 999)).toThrow(TypeError);
                expect(repository.findOperatorRefreshCredentialSession({ credentialDigest: digest('a'), nowMs: 1_100 })).toBeUndefined();
                expect(repository.revokeActiveOperatorSessionsForUser({ userId: 'operator', revokedAtMs: 1_300 })).toBe(1);
                expect(repository.revokeActiveOperatorSessionsForUser({ userId: 'operator', revokedAtMs: 1_300 })).toBe(0);
            });
        });
    });

    it('creates a refresh family only for a live session of an active operator and caps the credential', () => {
        withRuntime((runtime, { sql, count }) => {
            runtime.runInTransaction(transaction => {
                const repository = transaction.operatorSessions;
                repository.createOperatorSession(session);
                const family = (familyId: string, sessionId: string, nowMs = 1_000) =>
                    repository.createOperatorRefreshFamily({
                        familyId,
                        sessionId,
                        initialCredentialDigest: digest(familyId.slice(-1)),
                        nowMs,
                        credentialLifetimeMs: 10_000,
                    });

                expect(family('family-b', 'missing')).toEqual({ status: 'session-unavailable' });
                expect(family('family-c', session.sessionId, 2_000)).toEqual({ status: 'session-unavailable' });
                // The credential never outlives the idle/absolute deadline.
                expect(family('family-d', session.sessionId)).toEqual({ status: 'created', credentialExpiresAtMs: 2_000 });
                expect(family('family-e', session.sessionId)).toEqual({ status: 'session-unavailable' });
            });
        });
    });

    it('rotates a refresh credential once, rechecking the User, the operator binding and the token window', () => {
        withRuntime((runtime, { sql, count }) => {
            const rotate = (current: string, next: string, overrides: Record<string, number> = {}) =>
                runtime.runInTransaction(t =>
                    t.operatorSessions.rotateOperatorRefreshCredential({
                        currentCredentialDigest: digest(current),
                        nextCredentialDigest: digest(next),
                        nowMs: 1_200,
                        credentialLifetimeMs: 500,
                        accessTokenIssuedAtMs: 1_200,
                        accessTokenExpiresAtMs: 1_800,
                        ...overrides,
                    })
                );

            runtime.runInTransaction(t => {
                t.operatorSessions.createOperatorSession(session);
                t.operatorSessions.createOperatorRefreshFamily({
                    familyId: 'family-1',
                    sessionId: session.sessionId,
                    initialCredentialDigest: digest('a'),
                    nowMs: 1_000,
                    credentialLifetimeMs: 500,
                });
            });

            expect(
                runtime.runInTransaction(t => t.operatorSessions.findOperatorRefreshCredentialSession({ credentialDigest: digest('a'), nowMs: 1_200 }))
            ).toMatchObject({ sessionId: session.sessionId });

            // A token that outlives the idle deadline is refused without consuming the credential.
            expect(rotate('a', 'b', { accessTokenExpiresAtMs: 2_500 })).toEqual({ status: 'credential-unavailable' });
            expect(rotate('a', 'b')).toMatchObject({
                status: 'rotated',
                session: { sessionId: session.sessionId },
                credentialExpiresAtMs: 1_700,
            });
            expect(
                runtime.runInTransaction(t => t.operatorSessions.findOperatorRefreshCredentialSession({ credentialDigest: digest('b'), nowMs: 1_300 }))
            ).toMatchObject({ sessionId: session.sessionId });

            // A revoked operator binding stops refresh although the session row is intact.
            sql("UPDATE platform_operator_bindings SET status = 'revoked', revoked_at_ms = 1250");
            expect(rotate('b', 'c', { nowMs: 1_300, accessTokenIssuedAtMs: 1_300, accessTokenExpiresAtMs: 1_900 })).toEqual({
                status: 'credential-unavailable',
            });
            expect(
                runtime.runInTransaction(t => t.operatorSessions.findOperatorRefreshCredentialSession({ credentialDigest: digest('b'), nowMs: 1_300 }))
            ).toBeUndefined();
            expect(rotate('f', 'e')).toEqual({ status: 'credential-unavailable' });
            expect(() => rotate('b', 'b')).toThrow(TypeError);
        });
    });

    it('detects replay of a consumed credential and revokes only that family and session', () => {
        withRuntime((runtime, { sql, count }) => {
            runtime.runInTransaction(t => {
                t.operatorSessions.createOperatorSession(session);
                t.operatorSessions.createOperatorSession({ ...session, sessionId: 'other' });
                t.operatorSessions.createOperatorRefreshFamily({
                    familyId: 'family-1',
                    sessionId: session.sessionId,
                    initialCredentialDigest: digest('a'),
                    nowMs: 1_000,
                    credentialLifetimeMs: 500,
                });
            });
            const rotation = (current: string, next: string, nowMs: number) =>
                runtime.runInTransaction(t =>
                    t.operatorSessions.rotateOperatorRefreshCredential({
                        currentCredentialDigest: digest(current),
                        nextCredentialDigest: digest(next),
                        nowMs,
                        credentialLifetimeMs: 500,
                        accessTokenIssuedAtMs: nowMs,
                        accessTokenExpiresAtMs: nowMs + 300,
                    })
                );

            expect(rotation('a', 'b', 1_100).status).toBe('rotated');
            expect(rotation('a', 'c', 1_200)).toEqual({ status: 'replay-detected', userId: 'operator' });
            expect(runtime.runInTransaction(t => t.operatorSessions.findOperatorSession(session.sessionId))?.revokedAtMs).toBe(1_200);
            expect(runtime.runInTransaction(t => t.operatorSessions.findOperatorSession('other'))?.revokedAtMs).toBeNull();
            // The successor of the replayed credential no longer works either.
            expect(rotation('b', 'd', 1_300)).toEqual({ status: 'credential-unavailable' });
        });
    });
});

type Fixture = Readonly<{
    runtime: SqliteApplicationRuntime;
    sql: (statement: string) => void;
    count: (table: string) => number;
}>;

const withRuntime = (run: (runtime: SqliteApplicationRuntime, fixture: Fixture) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-operator-session-repository-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        bootstrap.connectionForInfrastructure.exec(`
            INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms)
            VALUES ('operator', 'active', 0, 1, 1), ('plain', 'active', 0, 1, 1);
            INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms)
            VALUES ('operator', 'active', 1, NULL);
        `);
    } finally {
        bootstrap.close();
    }

    const runtime = new SqliteApplicationRuntime(filename);
    const direct = new Database(filename);

    try {
        run(runtime, {
            runtime,
            sql: statement => void direct.exec(statement),
            count: table => (direct.prepare(`SELECT count(*) AS count FROM ${table}`).get() as { count: number }).count,
        });
    } finally {
        direct.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
