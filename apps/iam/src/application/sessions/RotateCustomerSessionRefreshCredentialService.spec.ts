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

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { CatalogCustomerSessionAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogCustomerSessionAuditEventFactoryAdapter';
import { NodeRefreshCredentialAdapter } from '../../adapters/outbound/crypto/NodeRefreshCredentialAdapter';
import { NodeUuidV7Adapter } from '../../adapters/outbound/crypto/NodeUuidV7Adapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from '../../adapters/outbound/sqlite/SqliteMigrations';
import { SqliteMigrationRunner } from '../../adapters/outbound/sqlite/SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import type { AuditFailureDiagnostic, AuditFailureLoggerPort } from '../ports/AuditFailureLoggerPort';
import type { CustomerAccessTokenClaims, CustomerAccessTokenPort } from '../ports/CustomerAccessTokenPort';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import { RotateCustomerSessionRefreshCredentialService } from './RotateCustomerSessionRefreshCredentialService';
import { CreateCustomerSessionService } from './CreateCustomerSessionService';

const context = {
    origin: 'internal' as const,
    coordinationId: parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ab'),
};
const SESSION_REFRESH_1 = '018f47a2-7b3c-7def-8abc-1234567890ad';
const SESSION_REFRESH_UNAFFECTED = '018f47a2-7b3c-7def-8abc-1234567890ae';

describe('RotateCustomerSessionRefreshCredentialService', () => {
    it('issues a replacement access token and rotates single-use credentials atomically', async () => {
        await withSeededRuntime(async (runtime, filename) => {
            let nowSeconds = 2;
            const credentials = new NodeRefreshCredentialAdapter();
            const initial = createSession(runtime, credentials, () => nowSeconds);
            const unaffected = createSession(runtime, credentials, () => nowSeconds, SESSION_REFRESH_UNAFFECTED);
            const accessTokens: CustomerAccessTokenPort & {
                readonly issueCustomerAccessToken: ReturnType<typeof vi.fn<(claims: CustomerAccessTokenClaims) => Promise<string>>>;
            } = {
                issueCustomerAccessToken: vi.fn(async () => 'synthetic-rotated-iam-access-token'),
            };
            const service = createService(runtime, credentials, () => nowSeconds, undefined, accessTokens);

            nowSeconds = 3;
            const rotated = await service.execute(refreshCommand(initial.refreshCredential));

            expect(rotated.status).toBe('rotated');

            if (rotated.status !== 'rotated') {
                throw new Error('Expected the active refresh credential to rotate.');
            }

            expect(rotated.value).toMatchObject({
                accessToken: 'synthetic-rotated-iam-access-token',
                accessTokenExpiresAtMs: 10_000,
                refreshCredentialExpiresAtMs: 10_000,
            });
            expect(accessTokens.issueCustomerAccessToken).toHaveBeenCalledExactlyOnceWith({
                userId: 'user-refresh-1',
                sessionId: parseUuidV7(SESSION_REFRESH_1),
                customerId: parseCustomerId('1000000001'),
                userSecurityEpoch: 0,
                issuedAtSeconds: parseUnixTimestampSeconds(3),
                notBeforeSeconds: parseUnixTimestampSeconds(3),
                expiresAtSeconds: parseUnixTimestampSeconds(10),
            });
            expect(rotated.value.refreshCredentialExpiresAtMs).toBe(10_000);
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.sessions.findCustomerSession(initial.sessionId)?.authenticationEvidence
                )
            ).toEqual({
                proof: {
                    version: 1,
                    method: 'webauthn',
                    uv: true,
                    authenticated_at_ms: 1_000,
                },
                timestampPrecisionMs: 1_000,
            });
            expect(
                runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession(initial.sessionId)?.lastActivityAtMs)
            ).toBe(3_000);

            nowSeconds = 4;
            const peerRuntime = new SqliteApplicationRuntime(filename);

            try {
                await expect(createService(peerRuntime, credentials, () => nowSeconds).execute(refreshCommand(initial.refreshCredential)))
                    .resolves.toEqual({
                    status: 'denied',
                    reasonCode: 'refresh-credential-unavailable',
                    auditPersisted: true,
                });
            } finally {
                peerRuntime.onApplicationShutdown();
            }

            const revokedAtFirstReplay = runtime.runInTransaction(transaction =>
                transaction.sessions.findCustomerSession(initial.sessionId)?.revokedAtMs
            );
            expect(revokedAtFirstReplay).toBe(4_000);

            nowSeconds = 5;
            await expect(service.execute(refreshCommand(initial.refreshCredential))).resolves.toMatchObject({
                status: 'denied',
                auditPersisted: true,
            });
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.sessions.findCustomerSession(initial.sessionId)?.revokedAtMs
                )
            ).toBe(revokedAtFirstReplay);

            const unaffectedRotation = await service.execute(refreshCommand(unaffected.refreshCredential));
            expect(unaffectedRotation.status).toBe('rotated');
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.sessions.findCustomerSession(unaffected.sessionId)?.revokedAtMs
                )
            ).toBeNull();

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                const events = reader.connectionForInfrastructure
                    .prepare('SELECT action, reason_code, actor_kind, actor_id, subject_type, subject_id, customer_id FROM audit_events ORDER BY occurred_at_ms, event_id')
                    .all();
                const payloads = reader.connectionForInfrastructure
                    .prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, event_id')
                    .all() as readonly { readonly payload_json: string }[];
                const refreshRows = reader.connectionForInfrastructure
                    .prepare('SELECT credential_digest, consumed_at_ms FROM refresh_credentials ORDER BY issued_at_ms')
                    .all() as readonly { readonly credential_digest: string; readonly consumed_at_ms: number | null }[];
                const families = reader.connectionForInfrastructure
                    .prepare('SELECT session_id, revoked_at_ms FROM refresh_families')
                    .all() as readonly { readonly session_id: string; readonly revoked_at_ms: number | null }[];

                expect(events).toHaveLength(4);
                expect(events).toEqual(
                    expect.arrayContaining([
                        expect.objectContaining({ action: 'session.customer.created', reason_code: 'completed' }),
                        {
                            action: 'session.refresh.replay_detected',
                            reason_code: 'refresh-credential-reuse',
                            actor_kind: 'system',
                            actor_id: 'iam',
                            subject_type: 'user',
                            subject_id: 'user-refresh-1',
                            customer_id: '1000000001',
                        },
                    ])
                );
                expect(refreshRows).toHaveLength(4);
                expect(refreshRows.find(row => row.credential_digest === credentials.digest(initial.refreshCredential))?.consumed_at_ms)
                    .toBe(3_000);
                expect(refreshRows.find(row => row.credential_digest === credentials.digest(unaffected.refreshCredential))?.consumed_at_ms)
                    .toBe(5_000);
                expect(refreshRows.find(row => row.credential_digest === credentials.digest(rotated.value.refreshCredential))?.consumed_at_ms)
                    .toBeNull();
                expect(families.find(family => family.session_id === initial.sessionId)?.revoked_at_ms).toBe(4_000);
                expect(families.find(family => family.session_id === unaffected.sessionId)?.revoked_at_ms).toBeNull();
                await expect(service.execute(refreshCommand(rotated.value.refreshCredential))).resolves.toMatchObject({
                    status: 'denied',
                    reasonCode: 'refresh-credential-unavailable',
                });
                expect(JSON.stringify(payloads)).not.toContain(initial.refreshCredential);
                expect(JSON.stringify(payloads)).not.toContain(rotated.value.refreshCredential);
                expect(JSON.stringify(payloads)).not.toContain(credentials.digest(initial.refreshCredential));
                expect(JSON.stringify(payloads)).not.toContain(initial.sessionId);
            } finally {
                reader.close();
            }
        });
    });

    it('rolls back audit and family/session revocation when replay outbox persistence fails', async () => {
        const diagnostics: AuditFailureDiagnostic[] = [];
        const logger: AuditFailureLoggerPort = { log: diagnostic => diagnostics.push(diagnostic) };

        await withSeededRuntime(async (runtime, filename) => {
            let nowSeconds = 2;
            const credentials = new NodeRefreshCredentialAdapter();
            const initial = createSession(runtime, credentials, () => nowSeconds);
            const service = createService(runtime, credentials, () => nowSeconds);

            nowSeconds = 3;
            const rotated = await service.execute(refreshCommand(initial.refreshCredential));

            if (rotated.status !== 'rotated') {
                throw new Error('Expected the active refresh credential to rotate.');
            }

            const trigger = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                trigger.connectionForInfrastructure.exec(`
                    CREATE TRIGGER reject_refresh_replay_outbox
                    BEFORE INSERT ON outbox_events
                    BEGIN
                        SELECT RAISE(FAIL, 'outbox store unavailable');
                    END;
                `);
            } finally {
                trigger.close();
            }

            nowSeconds = 4;
            await expect(service.execute(refreshCommand(initial.refreshCredential))).resolves.toEqual({
                status: 'denied',
                reasonCode: 'refresh-credential-unavailable',
                auditPersisted: false,
            });
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.sessions.findCustomerSession(initial.sessionId)?.revokedAtMs
                )
            ).toBeNull();

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT revoked_at_ms FROM refresh_families WHERE session_id = ?')
                        .get(initial.sessionId)
                ).toEqual({ revoked_at_ms: null });
                expect(
                    reader.connectionForInfrastructure
                        .prepare("SELECT count(*) AS count FROM audit_events WHERE action = 'session.refresh.replay_detected'")
                        .get()
                ).toEqual({ count: 0 });
            } finally {
                reader.close();
            }

            expect(diagnostics).toHaveLength(1);
            expect(diagnostics[0]).toMatchObject({
                failureCode: 'audit-transaction-rolled-back',
                operation: 'audit-outbox-append',
                action: 'session.refresh.replay_detected',
                reasonCode: 'refresh-credential-reuse',
            });
            expect(JSON.stringify(diagnostics)).not.toContain('user-refresh-1');
            expect(JSON.stringify(diagnostics)).not.toContain(initial.sessionId);
            expect(JSON.stringify(diagnostics)).not.toContain(initial.refreshCredential);
            expect(JSON.stringify(diagnostics)).not.toContain(rotated.value.refreshCredential);
        }, logger);
    });

    it('rejects refresh when the local state store is unavailable and records a sanitized console diagnostic', async () => {
        const diagnostics: AuditFailureDiagnostic[] = [];
        const logger: AuditFailureLoggerPort = { log: diagnostic => diagnostics.push(diagnostic) };

        await withSeededRuntime(async (runtime, _filename) => {
            let nowSeconds = 2;
            const credentials = new NodeRefreshCredentialAdapter();
            const initial = createSession(runtime, credentials, () => nowSeconds);
            const service = createService(runtime, credentials, () => nowSeconds, logger);

            runtime.onApplicationShutdown();

            await expect(service.execute(refreshCommand(initial.refreshCredential))).resolves.toEqual({
                status: 'denied',
                reasonCode: 'refresh-credential-unavailable',
            });
            expect(diagnostics).toEqual([
                { failureCode: 'local-state-store-unavailable', operation: 'customer-session-refresh' },
            ]);
            expect(JSON.stringify(diagnostics)).not.toContain(initial.refreshCredential);
            expect(JSON.stringify(diagnostics)).not.toContain(initial.sessionId);
        }, logger);
    });

    it('does not consume refresh when access-token signing fails', async () => {
        await withSeededRuntime(async (runtime, _filename) => {
            let nowSeconds = 2;
            const credentials = new NodeRefreshCredentialAdapter();
            const initial = createSession(runtime, credentials, () => nowSeconds);
            const failingSigner: CustomerAccessTokenPort = {
                issueCustomerAccessToken: vi.fn(async () => {
                    throw new Error('synthetic-signing-failure');
                }),
            };
            const failingService = createService(runtime, credentials, () => nowSeconds, undefined, failingSigner);

            nowSeconds = 3;
            await expect(failingService.execute(refreshCommand(initial.refreshCredential))).rejects.toThrow(
                'synthetic-signing-failure'
            );
            expect(
                runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession(initial.sessionId)?.revokedAtMs)
            ).toBeNull();

            const retry = await createService(runtime, credentials, () => nowSeconds).execute(
                refreshCommand(initial.refreshCredential)
            );

            expect(retry.status).toBe('rotated');
        });
    });

    it('fails closed without a configured token signer and leaves the active refresh credential usable', async () => {
        await withSeededRuntime(async (runtime, _filename) => {
            let nowSeconds = 2;
            const credentials = new NodeRefreshCredentialAdapter();
            const initial = createSession(runtime, credentials, () => nowSeconds);
            const serviceWithoutSigner = createService(runtime, credentials, () => nowSeconds, undefined, null);

            nowSeconds = 3;
            await expect(serviceWithoutSigner.execute(refreshCommand(initial.refreshCredential))).resolves.toEqual({
                status: 'denied',
                reasonCode: 'refresh-credential-unavailable',
            });
            expect(
                runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession(initial.sessionId)?.revokedAtMs)
            ).toBeNull();

            const retry = await createService(runtime, credentials, () => nowSeconds).execute(
                refreshCommand(initial.refreshCredential)
            );

            expect(retry.status).toBe('rotated');
        });
    });

    it('does not consume refresh when the signed access token expires before rotation commits', async () => {
        await withSeededRuntime(async (runtime, _filename) => {
            let nowSeconds = 2;
            const credentials = new NodeRefreshCredentialAdapter();
            const initial = createSession(runtime, credentials, () => nowSeconds);
            const slowSigner: CustomerAccessTokenPort = {
                issueCustomerAccessToken: vi.fn(async () => {
                    nowSeconds = 4;
                    return 'synthetic-expired-during-signing-token';
                }),
            };
            const service = createService(runtime, credentials, () => nowSeconds, undefined, slowSigner);

            nowSeconds = 3;
            await expect(service.execute(refreshCommand(initial.refreshCredential, 1_000))).resolves.toEqual({
                status: 'denied',
                reasonCode: 'refresh-credential-unavailable',
            });
            expect(
                runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession(initial.sessionId)?.revokedAtMs)
            ).toBeNull();

            const retry = await createService(runtime, credentials, () => nowSeconds).execute(
                refreshCommand(initial.refreshCredential, 1_000)
            );

            expect(retry.status).toBe('rotated');
        });
    });

    it('rechecks membership after preflight and preserves the refresh credential on a state change', async () => {
        await withSeededRuntime(async (runtime, filename) => {
            let nowSeconds = 2;
            const credentials = new NodeRefreshCredentialAdapter();
            const initial = createSession(runtime, credentials, () => nowSeconds);
            const signerThatChangesMembership: CustomerAccessTokenPort = {
                issueCustomerAccessToken: vi.fn(async () => {
                    const writer = new SqliteUnitOfWorkAdapter(filename, () => undefined);

                    try {
                        writer.connectionForInfrastructure
                            .prepare("UPDATE customer_memberships SET status = 'suspended' WHERE user_id = ? AND customer_id = ?")
                            .run('user-refresh-1', '1000000001');
                    } finally {
                        writer.close();
                    }

                    return 'synthetic-signed-token-before-membership-change';
                }),
            };
            const service = createService(runtime, credentials, () => nowSeconds, undefined, signerThatChangesMembership);

            nowSeconds = 3;
            await expect(service.execute(refreshCommand(initial.refreshCredential))).resolves.toEqual({
                status: 'denied',
                reasonCode: 'refresh-credential-unavailable',
            });
            expect(
                runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession(initial.sessionId)?.revokedAtMs)
            ).toBeNull();

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT consumed_at_ms FROM refresh_credentials WHERE credential_digest = ?')
                        .get(credentials.digest(initial.refreshCredential))
                ).toEqual({ consumed_at_ms: null });
            } finally {
                reader.close();
            }
        });
    });

    it('moves the idle deadline on refresh and refuses a refresh after the session went idle', async () => {
        await withSeededRuntime(async runtime => {
            let nowSeconds = 2;
            const credentials = new NodeRefreshCredentialAdapter();
            const active = createSession(runtime, credentials, () => nowSeconds);
            const idle = createSession(runtime, credentials, () => nowSeconds, SESSION_REFRESH_UNAFFECTED);
            const issued: CustomerAccessTokenClaims[] = [];
            const service = createService(runtime, credentials, () => nowSeconds, undefined, {
                issueCustomerAccessToken: async claims => {
                    issued.push(claims);
                    return 'synthetic-rotated-iam-access-token';
                },
            });
            const readSession = (sessionId: string) =>
                runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession(sessionId));

            // Created at 2 s with a 7 s idle timeout: idle until 9 s. Nothing but a refresh moves that deadline.
            expect(readSession(active.sessionId)).toMatchObject({ lastActivityAtMs: 2_000, idleExpiresAtMs: 9_000 });

            nowSeconds = 5;
            await expect(service.execute(refreshCommand(active.refreshCredential))).resolves.toMatchObject({
                status: 'rotated',
            });
            // The new idle deadline (5 s + 7 s) is capped by the 10 s absolute deadline, and so is the token.
            expect(readSession(active.sessionId)).toMatchObject({ lastActivityAtMs: 5_000, idleExpiresAtMs: 10_000 });
            expect(issued.at(-1)?.expiresAtSeconds).toBe(parseUnixTimestampSeconds(10));

            // The other session never refreshed: at 9 s it is idle and its credential cannot revive it.
            nowSeconds = 9;
            await expect(service.execute(refreshCommand(idle.refreshCredential))).resolves.toMatchObject({
                status: 'denied',
                reasonCode: 'refresh-credential-unavailable',
            });
            expect(readSession(idle.sessionId)).toMatchObject({ lastActivityAtMs: 2_000, idleExpiresAtMs: 9_000, revokedAtMs: null });
        });
    });
});

const createService = (
    runtime: SqliteApplicationRuntime,
    credentials: NodeRefreshCredentialAdapter,
    nowSeconds: () => number,
    logger: AuditFailureLoggerPort = { log: () => undefined },
    accessTokens: CustomerAccessTokenPort | null = {
        issueCustomerAccessToken: async () => 'synthetic-rotated-iam-access-token',
    }
): RotateCustomerSessionRefreshCredentialService =>
    new RotateCustomerSessionRefreshCredentialService(
        runtime,
        { now: () => parseUnixTimestampSeconds(nowSeconds()) },
        new CatalogCustomerSessionAuditEventFactoryAdapter(new NodeUuidV7Adapter()),
        credentials,
        logger,
        accessTokens ?? undefined
    );

const createSession = (
    runtime: SqliteApplicationRuntime,
    credentials: NodeRefreshCredentialAdapter,
    nowSeconds: () => number,
    sessionId = SESSION_REFRESH_1
): Readonly<{ sessionId: string; refreshCredential: string }> => {
    const result = new CreateCustomerSessionService(
        runtime,
        { now: () => parseUnixTimestampSeconds(nowSeconds()) },
        new CatalogCustomerSessionAuditEventFactoryAdapter(new NodeUuidV7Adapter()),
        new NodeUuidV7Adapter(),
        credentials
    ).execute({
        sessionId,
        userId: 'user-refresh-1',
        customerId: '1000000001',
        idleTimeoutMs: 7_000,
        refreshLifetimeMs: 20_000,
        absoluteExpiresAtMs: 10_000,
        authenticationConnectionId: 'human-connection-v1',
        verifiedAuthenticationEvidence: {
            issuer: 'https://keycloak.example.test/oidc',
            subject: 'subject-user-refresh-1',
            proof: {
                version: 1,
                method: 'webauthn',
                uv: true,
                authenticated_at_ms: 1_000,
            },
            timestampPrecisionMs: 1_000,
        },
        auditContext: { origin: 'internal' },
    });

    if (result.status !== 'completed') {
        throw new Error('Refresh test session could not be created.');
    }

    return { sessionId: result.value.sessionId, refreshCredential: result.value.refreshCredential };
};

const withSeededRuntime = async (
    run: (runtime: SqliteApplicationRuntime, filename: string) => void | Promise<void>,
    logger: AuditFailureLoggerPort = { log: () => undefined }
): Promise<void> => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-refresh-rotation-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        bootstrap.connectionForInfrastructure.exec(`
            INSERT INTO users (user_id, status, created_at_ms, updated_at_ms)
            VALUES ('user-refresh-1', 'active', 1, 1);
            INSERT INTO external_identities (issuer, subject, user_id, created_at_ms)
            VALUES ('https://keycloak.example.test/oidc', 'subject-user-refresh-1', 'user-refresh-1', 1);
            INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
            VALUES ('1000000001', 'Customer Alpha', 'active', 1, 1);
            INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms)
            VALUES ('user-refresh-1', '1000000001', 'active', 1, 1);
            INSERT INTO customer_oidc_connection_approvals (
                customer_id, connection_id, issuer, status, created_at_ms, updated_at_ms
            ) VALUES (
                '1000000001', 'human-connection-v1', 'https://keycloak.example.test/oidc', 'active', 1, 1
            );
            INSERT INTO customer_human_authentication_policies (
                customer_id, required_assurance_profile, status, created_at_ms, updated_at_ms
            ) VALUES ('1000000001', 'webauthn_uv_v1', 'active', 1, 1);
        `);
    } finally {
        bootstrap.close();
    }

    const runtime = new SqliteApplicationRuntime(filename, undefined, logger);

    try {
        await run(runtime, filename);
    } finally {
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};

const refreshCommand = (refreshCredential: string, jwtLifetimeMs = 60 * 60 * 1_000) => ({
    refreshCredential,
    refreshLifetimeMs: 20_000,
    jwtLifetimeMs,
    auditContext: context,
});
