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
import { RecordCustomerSessionActivityService } from '../../../application/sessions/RecordCustomerSessionActivityService';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../../../application/ports/IamTransactionPort';
import type { SynchronousTransactionResult } from '../../../application/ports/UnitOfWorkPort';
import { parseUnixTimestampSeconds } from '../../../domain/durations';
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
    authenticationConnectionId: null,
    authenticationEvidence: null,
};

describe('SQLite customer session repository', () => {
    it('captures the current User epoch and records each activity up to the absolute deadline', () => {
        withRuntime((runtime, filename) => {
            runtime.runInTransaction(transaction => {
                expect(transaction.sessions.createCustomerSession(defaultSession)).toBe(true);
                transaction.auditOutbox.append(sessionEvent('session-created-1'));
            });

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

            expect(recordActivity(runtime, defaultSession.sessionId, 1_500)).toMatchObject({
                status: 'recorded',
                session: { lastActivityAtMs: 1_500, idleExpiresAtMs: 2_500, version: 1 },
            });

            // A second connection can commit a later-running request with an older timestamp.
            const otherRuntime = new SqliteApplicationRuntime(filename);

            try {
                expect(recordActivity(otherRuntime, defaultSession.sessionId, 1_400)).toMatchObject({
                    status: 'recorded',
                    session: { lastActivityAtMs: 1_500, idleExpiresAtMs: 2_400, version: 2 },
                });
            } finally {
                otherRuntime.onApplicationShutdown();
            }

            expect(recordActivity(runtime, defaultSession.sessionId, 2_000)).toMatchObject({
                status: 'recorded',
                session: { lastActivityAtMs: 2_000, idleExpiresAtMs: 3_000, version: 3 },
            });
            expect(recordActivity(runtime, defaultSession.sessionId, 3_000)).toEqual({
                status: 'absolute-expired',
            });
        });
    });

    it('rejects idle expiry, revocation, inactive Users and stale User epochs', () => {
        withRuntime((runtime, filename) => {
            runtime.runInTransaction(transaction => {
                expect(transaction.sessions.createCustomerSession(defaultSession)).toBe(true);
                expect(
                    transaction.sessions.createCustomerSession({
                        ...defaultSession,
                        sessionId: 'session-idle-expired',
                        idleTimeoutMs: 500,
                    })
                ).toBe(true);
                expect(
                    transaction.sessions.createCustomerSession({
                        ...defaultSession,
                        sessionId: 'session-revoked',
                    })
                ).toBe(true);
                expect(
                    transaction.sessions.createCustomerSession({
                        ...defaultSession,
                        sessionId: 'session-stale-epoch',
                    })
                ).toBe(true);
                expect(
                    transaction.sessions.createCustomerSession({
                        ...defaultSession,
                        sessionId: 'session-user-suspended',
                    })
                ).toBe(true);
            });

            expect(recordActivity(runtime, 'session-idle-expired', 1_500)).toEqual({ status: 'idle-expired' });

            runtime.runInTransaction(transaction => {
                expect(transaction.sessions.revokeCustomerSession('session-revoked', 1_200)).toEqual({
                    status: 'revoked',
                });
                transaction.auditOutbox.append(sessionRevokedEvent('session-revoked-audit'));
            });
            expect(recordActivity(runtime, 'session-revoked', 1_300)).toEqual({ status: 'revoked' });

            const direct = new Database(filename);

            try {
                direct.prepare("UPDATE users SET status = 'suspended' WHERE user_id = 'user-1'").run();
                expect(recordActivity(runtime, 'session-user-suspended', 1_300)).toEqual({
                    status: 'user-unavailable',
                });
                direct.prepare("UPDATE users SET status = 'active' WHERE user_id = 'user-1'").run();
                direct.prepare("UPDATE users SET security_epoch = security_epoch + 1 WHERE user_id = 'user-1'").run();
            } finally {
                direct.close();
            }

            expect(recordActivity(runtime, 'session-stale-epoch', 1_300)).toEqual({
                status: 'security-epoch-changed',
            });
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

    it('allows an activity committed before revocation to be the last allow, then rejects later activity', () => {
        withRuntime(runtime => {
            runtime.runInTransaction(transaction => transaction.sessions.createCustomerSession(defaultSession));

            expect(recordActivity(runtime, defaultSession.sessionId, 1_500).status).toBe('recorded');

            runtime.runInTransaction(transaction => {
                expect(transaction.sessions.revokeCustomerSession(defaultSession.sessionId, 1_600)).toEqual({
                    status: 'revoked',
                });
                transaction.auditOutbox.append(sessionRevokedEvent('session-revoked-after-activity'));
            });

            expect(recordActivity(runtime, defaultSession.sessionId, 1_700)).toEqual({ status: 'revoked' });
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

    it('records activity through the application service using a clock sampled inside the transaction', () => {
        withRuntime(runtime => {
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.sessions.createCustomerSession({
                        ...defaultSession,
                        idleTimeoutMs: 2_000,
                        absoluteExpiresAtMs: 5_000,
                    })
                )
            ).toBe(true);

            let transactionOpen = false;
            const transactionAwareUnitOfWork: IamUnitOfWorkPort = {
                runInTransaction<T>(
                    operation: (transaction: IamTransactionPort) => SynchronousTransactionResult<T>
                ): T {
                    return runtime.runInTransaction(transaction => {
                        transactionOpen = true;

                        try {
                            return operation(transaction);
                        } finally {
                            transactionOpen = false;
                        }
                    });
                },
            };
            const service = new RecordCustomerSessionActivityService(transactionAwareUnitOfWork, {
                now: () => {
                    expect(transactionOpen).toBe(true);
                    return parseUnixTimestampSeconds(2);
                },
            });

            expect(service.execute(defaultSession.sessionId)).toMatchObject({
                status: 'recorded',
                session: { lastActivityAtMs: 2_000, idleExpiresAtMs: 4_000, version: 1 },
            });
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

    it('leaves the durable deadline unchanged when an activity write fails', () => {
        withRuntime((runtime, filename) => {
            runtime.runInTransaction(transaction => transaction.sessions.createCustomerSession(defaultSession));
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

            expect(() => recordActivity(runtime, defaultSession.sessionId, 1_500)).toThrow(
                'session store unavailable'
            );
            expect(readSession(runtime, defaultSession.sessionId)).toEqual(before);
        });
    });
});

const recordActivity = (runtime: SqliteApplicationRuntime, sessionId: string, nowMs: number) =>
    runtime.runInTransaction(transaction => transaction.sessions.recordAuthorizedActivity(sessionId, nowMs));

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
