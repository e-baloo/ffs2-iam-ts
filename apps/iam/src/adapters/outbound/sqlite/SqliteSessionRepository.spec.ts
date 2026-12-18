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
import type { RefreshCredentialDigest } from '../../../types/RefreshCredentialDigest';
import { SqliteApplicationRuntime } from './SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from './SqliteMigrations';
import { SqliteMigrationRunner } from './SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from './SqliteUnitOfWorkAdapter';

const defaultSession = {
    sessionId: 'session-1',
    userId: 'user-1',
    customerId: '1000000001',
    createdAtMs: 1_000,
    idleTimeoutMs: 1_000,
    absoluteExpiresAtMs: 3_000,
    authenticationConnectionId: 'connection-1',
    authenticationEvidence: {
        proof: { version: 1, method: 'webauthn', uv: true, authenticated_at_ms: 900 },
        timestampPrecisionMs: 1_000,
    },
} as const;

const digest = (character: string) => character.repeat(64) as RefreshCredentialDigest;

describe('SQLite customer session repository', () => {
    it('captures the current User epoch and moves the idle deadline only when a refresh rotates', () => {
        withRuntime((runtime, filename) => {
            runtime.runInTransaction(transaction => {
                expect(transaction.sessions.createCustomerSession(defaultSession)).toBe(true);
                transaction.auditOutbox.append(sessionEvent('session-created-1'));
            });
            createFamily(runtime, defaultSession.sessionId, 'a');

            const initial = readSession(runtime, defaultSession.sessionId);
            expect(initial).toMatchObject({
                userSecurityEpoch: 0,
                createdAtMs: 1_000,
                lastActivityAtMs: 1_000,
                idleTimeoutMs: 1_000,
                idleExpiresAtMs: 2_000,
                absoluteExpiresAtMs: 3_000,
                version: 0,
            });

            expect(rotate(runtime, 'a', 'b', 1_500)).toMatchObject({
                status: 'rotated',
                session: { lastActivityAtMs: 1_500, idleExpiresAtMs: 2_500, version: 1 },
                credentialExpiresAtMs: 2_500,
            });

            // A rotation never moves the idle deadline past the absolute deadline.
            expect(rotate(runtime, 'b', 'c', 2_200, { accessTokenExpiresAtMs: 3_000 })).toMatchObject({
                status: 'rotated',
                session: { lastActivityAtMs: 2_200, idleExpiresAtMs: 3_000, version: 2 },
                credentialExpiresAtMs: 3_000,
            });
            expect(readSession(runtime, defaultSession.sessionId)).toMatchObject({ idleExpiresAtMs: 3_000, version: 2 });

            // An access token that would outlive the new idle deadline is refused without consuming the credential.
            const other = new SqliteApplicationRuntime(filename);

            try {
                expect(rotate(other, 'c', 'd', 2_300, { accessTokenExpiresAtMs: 3_001 })).toEqual({
                    status: 'credential-unavailable',
                });
                expect(rotate(other, 'c', 'd', 2_300, { accessTokenExpiresAtMs: 3_000 }).status).toBe('rotated');
            } finally {
                other.onApplicationShutdown();
            }

            expect(rotate(runtime, 'd', 'e', 3_000)).toEqual({ status: 'credential-unavailable' });
        });
    });

    it('never moves the idle deadline outside a rotation: reads and token checks do not write', () => {
        withRuntime(runtime => {
            runtime.runInTransaction(transaction => transaction.sessions.createCustomerSession(defaultSession));
            createFamily(runtime, defaultSession.sessionId, 'a');
            const before = readSession(runtime, defaultSession.sessionId);

            runtime.runInTransaction(transaction => {
                transaction.sessions.findCustomerSession(defaultSession.sessionId);
                transaction.sessions.findCustomerRefreshCredentialSession({ credentialDigest: digest('a'), nowMs: 1_500 });
            });

            expect(readSession(runtime, defaultSession.sessionId)).toEqual(before);
        });
    });

    it('refuses to rotate after idle expiry, revocation, inactive Users and stale User epochs', () => {
        withRuntime((runtime, filename) => {
            const ids = ['session-ok', 'session-idle-expired', 'session-revoked', 'session-stale-epoch', 'session-user-suspended'];

            runtime.runInTransaction(transaction => {
                for (const sessionId of ids) {
                    expect(
                        transaction.sessions.createCustomerSession({
                            ...defaultSession,
                            sessionId,
                            idleTimeoutMs: sessionId === 'session-idle-expired' ? 500 : 1_000,
                        })
                    ).toBe(true);
                }
            });
            ids.forEach((sessionId, index) => createFamily(runtime, sessionId, String(index)));

            // The idle deadline (1_500) has passed without a refresh: the credential cannot revive the session.
            expect(rotate(runtime, '1', 'f', 1_500)).toEqual({ status: 'credential-unavailable' });

            runtime.runInTransaction(transaction => {
                expect(transaction.sessions.revokeCustomerSession('session-revoked', 1_200)).toEqual({ status: 'revoked' });
                transaction.auditOutbox.append(sessionRevokedEvent('session-revoked-audit'));
            });
            expect(rotate(runtime, '2', 'f', 1_300)).toEqual({ status: 'credential-unavailable' });

            const direct = new Database(filename);

            try {
                direct.prepare("UPDATE users SET status = 'suspended' WHERE user_id = 'user-1'").run();
                expect(rotate(runtime, '4', 'f', 1_300)).toEqual({ status: 'credential-unavailable' });
                direct.prepare("UPDATE users SET status = 'active' WHERE user_id = 'user-1'").run();
                direct.prepare("UPDATE users SET security_epoch = security_epoch + 1 WHERE user_id = 'user-1'").run();
            } finally {
                direct.close();
            }

            expect(rotate(runtime, '3', 'f', 1_300)).toEqual({ status: 'credential-unavailable' });
        });
    });

    it('does not create sessions for missing/inactive membership context', () => {
        withRuntime((runtime, filename) => {
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.sessions.createCustomerSession({ ...defaultSession, userId: 'unknown-user' })
                )
            ).toBe(false);

            const direct = new Database(filename);

            try {
                direct.prepare("UPDATE customer_memberships SET status = 'suspended' WHERE user_id = 'user-1'").run();
            } finally {
                direct.close();
            }

            expect(
                runtime.runInTransaction(transaction => transaction.sessions.createCustomerSession(defaultSession))
            ).toBe(false);
        });
    });

    it('rejects invalid proof metadata before writing a session', () => {
        withRuntime(runtime => {
            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.sessions.createCustomerSession({
                        ...defaultSession,
                        authenticationEvidence: {
                            proof: {
                                version: 1,
                                method: 'webauthn',
                                uv: false,
                                authenticated_at_ms: 1_250,
                            } as never,
                            timestampPrecisionMs: 1_000,
                        },
                    })
                )
            ).toThrow('Session authentication evidence is invalid.');
            expect(readSession(runtime, defaultSession.sessionId)).toBeUndefined();
        });
    });

    it('lets a rotation committed before revocation be the last one, then refuses a later rotation', () => {
        withRuntime(runtime => {
            runtime.runInTransaction(transaction => transaction.sessions.createCustomerSession(defaultSession));
            createFamily(runtime, defaultSession.sessionId, 'a');

            expect(rotate(runtime, 'a', 'b', 1_500).status).toBe('rotated');

            runtime.runInTransaction(transaction => {
                expect(transaction.sessions.revokeCustomerSession(defaultSession.sessionId, 1_600)).toEqual({
                    status: 'revoked',
                });
                transaction.auditOutbox.append(sessionRevokedEvent('session-revoked-after-rotation'));
            });

            expect(rotate(runtime, 'b', 'c', 1_700)).toEqual({ status: 'credential-unavailable' });
        });
    });

    it('makes repeated session revocation an idempotent no-op and distinguishes a missing session', () => {
        withRuntime((runtime, filename) => {
            runtime.runInTransaction(transaction => transaction.sessions.createCustomerSession(defaultSession));

            expect(
                runtime.runInTransaction(transaction =>
                    transaction.sessions.revokeCustomerSession(defaultSession.sessionId, 1_200)
                )
            ).toEqual({ status: 'revoked' });

            const afterFirstRevocation = readSession(runtime, defaultSession.sessionId);

            expect(
                runtime.runInTransaction(transaction =>
                    transaction.sessions.revokeCustomerSession(defaultSession.sessionId, 1_300)
                )
            ).toEqual({ status: 'already-revoked' });
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.sessions.revokeCustomerSession('missing-session', 1_300)
                )
            ).toEqual({ status: 'not-found' });
            expect(readSession(runtime, defaultSession.sessionId)).toEqual(afterFirstRevocation);

            const direct = new Database(filename);

            try {
                expect(
                    direct.prepare('SELECT revoked_at_ms, version FROM sessions WHERE session_id = ?').get(
                        defaultSession.sessionId
                    )
                ).toEqual({ revoked_at_ms: 1_200, version: 1 });
            } finally {
                direct.close();
            }
        });
    });

    it('rejects a revocation timestamp earlier than session creation', () => {
        withRuntime(runtime => {
            runtime.runInTransaction(transaction => transaction.sessions.createCustomerSession(defaultSession));

            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.sessions.revokeCustomerSession(defaultSession.sessionId, 999)
                )
            ).toThrow('precedes session creation');
            expect(readSession(runtime, defaultSession.sessionId)?.revokedAtMs).toBeNull();
        });
    });

    it('rolls back session creation and revocation when required audit persistence fails', () => {
        withRuntime(runtime => {
            runtime.runInTransaction(transaction =>
                transaction.auditOutbox.append(sessionEvent('duplicate-audit-event'))
            );

            expect(() =>
                runtime.runInTransaction(transaction => {
                    transaction.sessions.createCustomerSession(defaultSession);
                    transaction.auditOutbox.append(sessionEvent('duplicate-audit-event'));
                })
            ).toThrow();
            expect(readSession(runtime, defaultSession.sessionId)).toBeUndefined();

            runtime.runInTransaction(transaction => {
                transaction.sessions.createCustomerSession(defaultSession);
                transaction.auditOutbox.append(sessionEvent('session-created-2'));
            });

            expect(() =>
                runtime.runInTransaction(transaction => {
                    transaction.sessions.revokeCustomerSession(defaultSession.sessionId, 1_200);
                    transaction.auditOutbox.append(sessionEvent('duplicate-audit-event'));
                })
            ).toThrow();
            expect(readSession(runtime, defaultSession.sessionId)?.revokedAtMs).toBeNull();
        });
    });

    it('leaves the durable deadline and the credential unchanged when the rotation write fails', () => {
        withRuntime((runtime, filename) => {
            runtime.runInTransaction(transaction => transaction.sessions.createCustomerSession(defaultSession));
            createFamily(runtime, defaultSession.sessionId, 'a');
            const before = readSession(runtime, defaultSession.sessionId);
            const direct = new Database(filename);

            try {
                direct.exec(`
                    CREATE TRIGGER reject_session_activity
                    BEFORE UPDATE OF last_activity_at_ms ON sessions
                    BEGIN
                        SELECT RAISE(FAIL, 'session store unavailable');
                    END;
                `);
            } finally {
                direct.close();
            }

            expect(() => rotate(runtime, 'a', 'b', 1_500)).toThrow('session store unavailable');
            expect(readSession(runtime, defaultSession.sessionId)).toEqual(before);
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.sessions.findCustomerRefreshCredentialSession({ credentialDigest: digest('a'), nowMs: 1_500 })
                )
            ).toMatchObject({ sessionId: defaultSession.sessionId });
        });
    });
});

const createFamily = (runtime: SqliteApplicationRuntime, sessionId: string, credential: string) =>
    runtime.runInTransaction(transaction =>
        transaction.sessions.createCustomerRefreshFamily({
            familyId: `family-${sessionId}`,
            sessionId,
            initialCredentialDigest: digest(credential),
            nowMs: 1_000,
            credentialLifetimeMs: 10_000,
        })
    );

/** One refresh rotation at `nowMs`; the access token lives until the new idle deadline unless overridden. */
const rotate = (
    runtime: SqliteApplicationRuntime,
    current: string,
    next: string,
    nowMs: number,
    overrides: { accessTokenExpiresAtMs?: number } = {}
) =>
    runtime.runInTransaction(transaction =>
        transaction.sessions.rotateCustomerRefreshCredential({
            currentCredentialDigest: digest(current),
            nextCredentialDigest: digest(next),
            nowMs,
            credentialLifetimeMs: 10_000,
            accessTokenIssuedAtMs: nowMs,
            accessTokenExpiresAtMs: overrides.accessTokenExpiresAtMs ?? nowMs + 1_000,
        })
    );

const readSession = (runtime: SqliteApplicationRuntime, sessionId: string) =>
    runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession(sessionId));

const sessionEvent = (eventId: string) => ({
    eventId,
    schemaVersion: 1,
    occurredAtMs: 1_000,
    action: 'session.customer.created',
    reasonCode: 'completed',
    origin: 'internal',
    subject: { type: 'customer-session', id: 'user-1' },
});

const sessionRevokedEvent = (eventId: string) => ({
    ...sessionEvent(eventId),
    action: 'session.customer.revoked',
});

const withRuntime = (run: (runtime: SqliteApplicationRuntime, filename: string) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-session-repository-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        bootstrap.connectionForInfrastructure.exec(`
            INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms)
            VALUES ('user-1', 'active', 0, 1, 1);
            INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
            VALUES ('1000000001', 'Customer Alpha', 'active', 1, 1);
            INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms)
            VALUES ('user-1', '1000000001', 'active', 1, 1);
        `);
    } finally {
        bootstrap.close();
    }

    const runtime = new SqliteApplicationRuntime(filename);

    try {
        run(runtime, filename);
    } finally {
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
