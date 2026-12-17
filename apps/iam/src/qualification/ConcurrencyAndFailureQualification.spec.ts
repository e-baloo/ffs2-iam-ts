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

import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { CatalogCustomerSessionAuditEventFactoryAdapter } from '../adapters/outbound/audit/CatalogCustomerSessionAuditEventFactoryAdapter';
import { NodeRefreshCredentialAdapter } from '../adapters/outbound/crypto/NodeRefreshCredentialAdapter';
import { NodeUuidV7Adapter } from '../adapters/outbound/crypto/NodeUuidV7Adapter';
import { SqliteApplicationRuntime } from '../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from '../adapters/outbound/sqlite/SqliteMigrations';
import { SqliteMigrationError, SqliteMigrationRunner } from '../adapters/outbound/sqlite/SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from '../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { CreateCustomerSessionService } from '../application/sessions/CreateCustomerSessionService';
import { RotateCustomerSessionRefreshCredentialService } from '../application/sessions/RotateCustomerSessionRefreshCredentialService';
import type { AuditFailureLoggerPort } from '../application/ports/AuditFailureLoggerPort';
import type { CustomerAccessTokenPort } from '../application/ports/CustomerAccessTokenPort';
import { parseUnixTimestampSeconds } from '../domain/durations';
import { parseUuidV7 } from '../types/UuidV7';

/**
 * Local, non-live acceptance suite (TODO: expiration, revocation, replay, storage failure, concurrency).
 * It runs the real SQLite adapters over several connections and, where the OS matters, over real processes.
 * It never contacts a provider and only touches disposable temporary databases.
 */

const SESSION_ID = '018f47a2-7b3c-7def-8abc-1234567890ad';
const context = { origin: 'internal' as const, coordinationId: parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ab') };
// The path of the driver is resolved here so that a plain child process can load the very same build.
const DRIVER_PATH = createRequire(import.meta.url).resolve('better-sqlite3');

describe('IAM concurrency and storage-failure qualification (local SQLite)', () => {
    it('lets exactly one of two workers rotate a refresh credential when they race between preflight and commit', async () => {
        await withSeededDatabase(async ({ filename, runtime }) => {
            const credentials = new NodeRefreshCredentialAdapter();
            const peer = new SqliteApplicationRuntime(filename);

            try {
                const initial = createSession(runtime, credentials);
                const peerSigner: CustomerAccessTokenPort = { issueCustomerAccessToken: async () => 'token-of-peer' };
                const peerService = createRotation(peer, credentials, peerSigner);
                let peerResult: Awaited<ReturnType<typeof peerService.execute>> | undefined;
                // The peer worker commits its rotation while the first worker is signing, which is the widest race window.
                const racingSigner: CustomerAccessTokenPort = {
                    issueCustomerAccessToken: async () => {
                        peerResult = await peerService.execute(refreshCommand(initial.refreshCredential));

                        return 'token-of-loser';
                    },
                };
                const racing = await createRotation(runtime, credentials, racingSigner).execute(
                    refreshCommand(initial.refreshCredential)
                );

                expect(peerResult?.status).toBe('rotated');
                expect(racing).toMatchObject({ status: 'denied', reasonCode: 'refresh-credential-unavailable' });
                expect(JSON.stringify(racing)).not.toContain('token-of-loser');

                const successor = peerResult?.status === 'rotated' ? peerResult.value.refreshCredential : '';
                const [state] = readRows<{ revoked_at_ms: number | null }>(
                    filename,
                    'SELECT revoked_at_ms FROM refresh_families WHERE session_id = ?',
                    SESSION_ID
                );
                // Reuse of a consumed credential is a replay signal: the whole family is revoked, so the winner's successor dies too.
                expect(state?.revoked_at_ms).not.toBeNull();
                await expect(createRotation(runtime, credentials).execute(refreshCommand(successor))).resolves.toMatchObject({
                    status: 'denied',
                });
                expect(
                    readRows<{ action: string }>(
                        filename,
                        "SELECT action FROM audit_events WHERE action LIKE 'session.refresh.%'"
                    )
                        .map(row => row.action)
                        .sort()
                ).toEqual(['session.refresh.replay_detected']);
            } finally {
                peer.onApplicationShutdown();
            }
        });
    });

    it('fails closed with no partial state while another process holds the writer lock, and recovers once it is gone', async () => {
        const diagnostics: unknown[] = [];
        const logger: AuditFailureLoggerPort = { log: diagnostic => diagnostics.push(diagnostic) };

        await withSeededDatabase(async ({ filename, runtime }) => {
            const credentials = new NodeRefreshCredentialAdapter();
            const initial = createSession(runtime, credentials);
            const holder = await holdWriterLockInChildProcess(filename);

            try {
                const startedAt = Date.now();
                await expect(
                    createRotation(runtime, credentials, undefined, logger).execute(refreshCommand(initial.refreshCredential))
                ).resolves.toEqual({ status: 'denied', reasonCode: 'refresh-credential-unavailable' });
                // The bounded busy timeout (5 s) applies: the call neither hangs forever nor returns instantly.
                expect(Date.now() - startedAt).toBeGreaterThanOrEqual(4_000);
                expect(diagnostics).toEqual([
                    { failureCode: 'local-state-store-unavailable', operation: 'customer-session-refresh' },
                ]);
            } finally {
                holder.kill();
                await holder.exited;
            }

            // The crashed holder never committed; its lock is released by the operating system.
            expect(readRows(filename, "SELECT 1 FROM users WHERE user_id = 'user-uncommitted'")).toEqual([]);
            expect(
                readRows<{ consumed_at_ms: number | null }>(filename, 'SELECT consumed_at_ms FROM refresh_credentials')
            ).toEqual([{ consumed_at_ms: null }]);
            await expect(
                createRotation(runtime, credentials).execute(refreshCommand(initial.refreshCredential))
            ).resolves.toMatchObject({ status: 'rotated' });
        });
    }, 30_000);

    it('keeps committed data and drops an open transaction when a writer process is killed', async () => {
        await withSeededDatabase(async ({ filename, runtime }) => {
            const script = `
                const Database = require(process.argv[1]);
                const db = new Database(process.argv[2]);
                db.pragma('journal_mode = WAL');
                db.pragma('synchronous = FULL');
                db.exec("INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES ('user-committed', 'active', 1, 1)");
                db.exec('BEGIN IMMEDIATE');
                db.exec("INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES ('user-in-flight', 'active', 1, 1)");
                process.kill(process.pid, 'SIGKILL');
            `;

            expect(() => execFileSync(process.execPath, ['-e', script, DRIVER_PATH, filename], { stdio: 'pipe' })).toThrow(
                expect.objectContaining({ signal: 'SIGKILL' })
            );

            // The surviving runtime and a freshly restarted one keep working, and see the durable write only.
            const restarted = new SqliteApplicationRuntime(filename);

            try {
                expect(readUserIds(filename)).toContain('user-committed');
                expect(readUserIds(filename)).not.toContain('user-in-flight');
                expect(
                    runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession(SESSION_ID))
                ).toBeUndefined();
            } finally {
                restarted.onApplicationShutdown();
            }
        });
    });

    it('rolls a whole transaction back on a full disk, keeps earlier commits, and works again once space returns', async () => {
        await withMigratedUnitOfWork(unitOfWork => {
            const connection = unitOfWork.connectionForInfrastructure;
            const insertUsers = (prefix: string, count: number): void =>
                unitOfWork.runInTransaction(() => {
                    const statement = connection.prepare(
                        "INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, 'active', 1, 1)"
                    );

                    for (let index = 0; index < count; index += 1) {
                        statement.run(`${prefix}-${index}-${'x'.repeat(200)}`);
                    }
                });
            const countUsers = (): number => (connection.prepare('SELECT COUNT(*) AS n FROM users').get() as { n: number }).n;

            insertUsers('before', 3);
            connection.pragma(`max_page_count = ${connection.pragma('page_count', { simple: true }) as number}`);

            expect(() => insertUsers('during', 20_000)).toThrow(expect.objectContaining({ code: 'SQLITE_FULL' }));
            expect(countUsers()).toBe(3);

            connection.pragma('max_page_count = 1073741823');
            insertUsers('after', 5);
            expect(countUsers()).toBe(8);
        });
    });

    it('hands an outbox batch to one worker at a time across connections and fences the stale one after lease expiry', async () => {
        await withSeededDatabase(({ filename, runtime }) => {
            const peer = new SqliteApplicationRuntime(filename);

            try {
                runtime.runInTransaction(transaction =>
                    transaction.auditOutbox.append({
                        eventId: 'event-concurrent',
                        schemaVersion: 1,
                        occurredAtMs: 1,
                        action: 'user.identity.provisioned',
                        reasonCode: 'completed',
                        origin: 'internal',
                    })
                );
                const claim = (worker: SqliteApplicationRuntime, owner: string, nowMs: number) =>
                    worker.claimBatch({ nowMs, leaseExpiresAtMs: nowMs + 10, leaseOwner: owner, limit: 10 });

                expect(claim(runtime, 'worker-a', 1)).toHaveLength(1);
                expect(claim(peer, 'worker-b', 5)).toEqual([]);
                expect(claim(peer, 'worker-b', 11)).toHaveLength(1);
                // The first worker is fenced even though its connection is healthy.
                expect(runtime.markPublished('event-concurrent', 'worker-a', 12)).toBe(false);
                expect(peer.markPublished('event-concurrent', 'worker-b', 12)).toBe(true);
                expect(claim(runtime, 'worker-a', 100)).toEqual([]);
            } finally {
                peer.onApplicationShutdown();
            }
        });
    });

    it('starts repeatedly on one database without re-applying migrations or altering the schema history', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-restart-'));
        const filename = join(directory, 'iam.sqlite');

        try {
            const first = new SqliteApplicationRuntime(filename);
            const second = new SqliteApplicationRuntime(filename);
            first.onApplicationShutdown();
            second.onApplicationShutdown();
            new SqliteApplicationRuntime(filename).onApplicationShutdown();

            expect(
                readRows<{ version: number }>(filename, 'SELECT version FROM iam_schema_migrations ORDER BY version').map(
                    row => row.version
                )
            ).toEqual(IAM_SQLITE_MIGRATIONS.map(migration => migration.version));
        } finally {
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('refuses to start while another process holds the writer lock instead of serving without a schema check', async () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-locked-start-'));
        const filename = join(directory, 'iam.sqlite');
        new SqliteApplicationRuntime(filename).onApplicationShutdown();
        const holder = await holdWriterLockInChildProcess(filename);

        try {
            expect(() => new SqliteApplicationRuntime(filename)).toThrow(SqliteMigrationError);
        } finally {
            holder.kill();
            await holder.exited;
            rmSync(directory, { recursive: true, force: true });
        }
    }, 30_000);
});

type Seeded = { readonly filename: string; readonly runtime: SqliteApplicationRuntime };

const withSeededDatabase = async (run: (seeded: Seeded) => void | Promise<void>): Promise<void> => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-qualification-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        bootstrap.connectionForInfrastructure.exec(`
            INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES ('user-refresh-1', 'active', 1, 1);
            INSERT INTO external_identities (issuer, subject, user_id, created_at_ms)
            VALUES ('https://keycloak.example.test/oidc', 'subject-user-refresh-1', 'user-refresh-1', 1);
            INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
            VALUES ('1000000001', 'Customer Alpha', 'active', 1, 1);
            INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms)
            VALUES ('user-refresh-1', '1000000001', 'active', 1, 1);
            INSERT INTO customer_oidc_connection_approvals (customer_id, connection_id, issuer, status, created_at_ms, updated_at_ms)
            VALUES ('1000000001', 'human-connection-v1', 'https://keycloak.example.test/oidc', 'active', 1, 1);
            INSERT INTO customer_human_authentication_policies (customer_id, required_assurance_profile, status, created_at_ms, updated_at_ms)
            VALUES ('1000000001', 'webauthn_uv_v1', 'active', 1, 1);
        `);
    } finally {
        bootstrap.close();
    }

    const runtime = new SqliteApplicationRuntime(filename);

    try {
        await run({ filename, runtime });
    } finally {
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};

const withMigratedUnitOfWork = async (run: (unitOfWork: SqliteUnitOfWorkAdapter<undefined>) => void): Promise<void> => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-disk-full-'));
    const unitOfWork = new SqliteUnitOfWorkAdapter<undefined>(join(directory, 'iam.sqlite'), () => undefined);

    try {
        new SqliteMigrationRunner(unitOfWork.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        run(unitOfWork);
    } finally {
        unitOfWork.close();
        rmSync(directory, { recursive: true, force: true });
    }
};

/** A separate OS process takes the SQLite writer lock with an uncommitted write and holds it until killed. */
const holdWriterLockInChildProcess = async (
    filename: string
): Promise<{ readonly kill: () => void; readonly exited: Promise<void> }> => {
    const script = `
        const Database = require(process.argv[1]);
        const db = new Database(process.argv[2]);
        db.pragma('journal_mode = WAL');
        db.exec('BEGIN IMMEDIATE');
        db.exec("INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES ('user-uncommitted', 'active', 1, 1)");
        process.stdout.write('locked\\n');
        setInterval(() => undefined, 1_000);
    `;
    const child = spawn(process.execPath, ['-e', script, DRIVER_PATH, filename], { stdio: ['ignore', 'pipe', 'inherit'] });
    const exited = new Promise<void>(resolve => child.once('exit', () => resolve()));

    await new Promise<void>((resolve, reject) => {
        child.stdout.once('data', () => resolve());
        child.once('error', reject);
        child.once('exit', () => reject(new Error('Lock holder exited before locking.')));
    });

    return { kill: () => child.kill('SIGKILL'), exited };
};

const createRotation = (
    runtime: SqliteApplicationRuntime,
    credentials: NodeRefreshCredentialAdapter,
    accessTokens: CustomerAccessTokenPort = { issueCustomerAccessToken: async () => 'synthetic-rotated-iam-access-token' },
    logger: AuditFailureLoggerPort = { log: () => undefined }
): RotateCustomerSessionRefreshCredentialService =>
    new RotateCustomerSessionRefreshCredentialService(
        runtime,
        { now: () => parseUnixTimestampSeconds(3) },
        new CatalogCustomerSessionAuditEventFactoryAdapter(new NodeUuidV7Adapter()),
        credentials,
        logger,
        accessTokens
    );

const createSession = (
    runtime: SqliteApplicationRuntime,
    credentials: NodeRefreshCredentialAdapter
): Readonly<{ sessionId: string; refreshCredential: string }> => {
    const result = new CreateCustomerSessionService(
        runtime,
        { now: () => parseUnixTimestampSeconds(2) },
        new CatalogCustomerSessionAuditEventFactoryAdapter(new NodeUuidV7Adapter()),
        new NodeUuidV7Adapter(),
        credentials
    ).execute({
        sessionId: SESSION_ID,
        userId: 'user-refresh-1',
        customerId: '1000000001',
        idleTimeoutMs: 7_000,
        refreshLifetimeMs: 20_000,
        absoluteExpiresAtMs: 10_000,
        authenticationConnectionId: 'human-connection-v1',
        verifiedAuthenticationEvidence: {
            issuer: 'https://keycloak.example.test/oidc',
            subject: 'subject-user-refresh-1',
            proof: { version: 1, method: 'webauthn', uv: true, authenticated_at_ms: 1_000 },
            timestampPrecisionMs: 1_000,
        },
        auditContext: { origin: 'internal' },
    });

    if (result.status !== 'completed') {
        throw new Error('Qualification session could not be created.');
    }

    return { sessionId: result.value.sessionId, refreshCredential: result.value.refreshCredential };
};

const refreshCommand = (refreshCredential: string) => ({
    refreshCredential,
    refreshLifetimeMs: 20_000,
    jwtLifetimeMs: 60 * 60 * 1_000,
    auditContext: context,
});

const readRows = <T = unknown>(filename: string, sql: string, ...parameters: readonly string[]): readonly T[] => {
    const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        return reader.connectionForInfrastructure.prepare(sql).all(...parameters) as T[];
    } finally {
        reader.close();
    }
};

const readUserIds = (filename: string): readonly string[] =>
    readRows<{ user_id: string }>(filename, 'SELECT user_id FROM users').map(row => row.user_id);
