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
import { describe, expect, it } from 'vitest';
import { CatalogCustomerSessionAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogCustomerSessionAuditEventFactoryAdapter';
import { NodeRefreshCredentialAdapter } from '../../adapters/outbound/crypto/NodeRefreshCredentialAdapter';
import { NodeUuidV7Adapter } from '../../adapters/outbound/crypto/NodeUuidV7Adapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from '../../adapters/outbound/sqlite/SqliteMigrations';
import { SqliteMigrationRunner } from '../../adapters/outbound/sqlite/SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import type { AuditFailureDiagnostic, AuditFailureLoggerPort } from '../ports/AuditFailureLoggerPort';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseUuidV7 } from '../../types/UuidV7';
import { RotateCustomerSessionRefreshCredentialService } from './RotateCustomerSessionRefreshCredentialService';
import { CreateCustomerSessionService } from './CreateCustomerSessionService';

const context = {
    origin: 'internal' as const,
    coordinationId: parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ab'),
};

describe('RotateCustomerSessionRefreshCredentialService', () => {
    it('rotates single-use credentials across runtime connections and revokes only the replaying session', () => {
        withSeededRuntime((runtime, filename) => {
            let nowSeconds = 2;
            const credentials = new NodeRefreshCredentialAdapter();
            const initial = createSession(runtime, credentials, () => nowSeconds);
            const unaffected = createSession(runtime, credentials, () => nowSeconds, 'session-refresh-unaffected');
            const service = createService(runtime, credentials, () => nowSeconds);

            nowSeconds = 3;
            const rotated = service.execute({
                refreshCredential: initial.refreshCredential,
                refreshLifetimeMs: 20_000,
                auditContext: context,
            });

            expect(rotated.status).toBe('rotated');

            if (rotated.status !== 'rotated') {
                throw new Error('Expected the active refresh credential to rotate.');
            }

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

            nowSeconds = 4;
            const peerRuntime = new SqliteApplicationRuntime(filename);

            try {
                expect(
                    createService(peerRuntime, credentials, () => nowSeconds).execute({
                        refreshCredential: initial.refreshCredential,
                        refreshLifetimeMs: 20_000,
                        auditContext: context,
                    })
                ).toEqual({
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
            expect(
                service.execute({
                    refreshCredential: initial.refreshCredential,
                    refreshLifetimeMs: 20_000,
                    auditContext: context,
                })
            ).toMatchObject({ status: 'denied', auditPersisted: true });
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.sessions.findCustomerSession(initial.sessionId)?.revokedAtMs
                )
            ).toBe(revokedAtFirstReplay);

            const unaffectedRotation = service.execute({
                refreshCredential: unaffected.refreshCredential,
                refreshLifetimeMs: 20_000,
                auditContext: context,
            });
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
                expect(
                    service.execute({
                        refreshCredential: rotated.value.refreshCredential,
                        refreshLifetimeMs: 20_000,
                        auditContext: context,
                    })
                ).toMatchObject({ status: 'denied', reasonCode: 'refresh-credential-unavailable' });
                expect(JSON.stringify(payloads)).not.toContain(initial.refreshCredential);
                expect(JSON.stringify(payloads)).not.toContain(rotated.value.refreshCredential);
                expect(JSON.stringify(payloads)).not.toContain(credentials.digest(initial.refreshCredential));
                expect(JSON.stringify(payloads)).not.toContain(initial.sessionId);
            } finally {
                reader.close();
            }
        });
    });

    it('rolls back audit and family/session revocation when replay outbox persistence fails', () => {
        const diagnostics: AuditFailureDiagnostic[] = [];
        const logger: AuditFailureLoggerPort = { log: diagnostic => diagnostics.push(diagnostic) };

        withSeededRuntime((runtime, filename) => {
            let nowSeconds = 2;
            const credentials = new NodeRefreshCredentialAdapter();
            const initial = createSession(runtime, credentials, () => nowSeconds);
            const service = createService(runtime, credentials, () => nowSeconds);

            nowSeconds = 3;
            const rotated = service.execute({
                refreshCredential: initial.refreshCredential,
                refreshLifetimeMs: 20_000,
                auditContext: context,
            });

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
            expect(
                service.execute({
                    refreshCredential: initial.refreshCredential,
                    refreshLifetimeMs: 20_000,
                    auditContext: context,
                })
            ).toEqual({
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

    it('rejects refresh when the local state store is unavailable and records a sanitized console diagnostic', () => {
        const diagnostics: AuditFailureDiagnostic[] = [];
        const logger: AuditFailureLoggerPort = { log: diagnostic => diagnostics.push(diagnostic) };

        withSeededRuntime((runtime, _filename) => {
            let nowSeconds = 2;
            const credentials = new NodeRefreshCredentialAdapter();
            const initial = createSession(runtime, credentials, () => nowSeconds);
            const service = createService(runtime, credentials, () => nowSeconds, logger);

            runtime.onApplicationShutdown();

            expect(
                service.execute({
                    refreshCredential: initial.refreshCredential,
                    refreshLifetimeMs: 20_000,
                    auditContext: context,
                })
            ).toEqual({ status: 'denied', reasonCode: 'refresh-credential-unavailable' });
            expect(diagnostics).toEqual([
                { failureCode: 'local-state-store-unavailable', operation: 'customer-session-refresh' },
            ]);
            expect(JSON.stringify(diagnostics)).not.toContain(initial.refreshCredential);
            expect(JSON.stringify(diagnostics)).not.toContain(initial.sessionId);
        }, logger);
    });
});

const createService = (
    runtime: SqliteApplicationRuntime,
    credentials: NodeRefreshCredentialAdapter,
    nowSeconds: () => number,
    logger: AuditFailureLoggerPort = { log: () => undefined }
): RotateCustomerSessionRefreshCredentialService =>
    new RotateCustomerSessionRefreshCredentialService(
        runtime,
        { now: () => parseUnixTimestampSeconds(nowSeconds()) },
        new CatalogCustomerSessionAuditEventFactoryAdapter(new NodeUuidV7Adapter()),
        credentials,
        logger
    );

const createSession = (
    runtime: SqliteApplicationRuntime,
    credentials: NodeRefreshCredentialAdapter,
    nowSeconds: () => number,
    sessionId = 'session-refresh-1'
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

const withSeededRuntime = (
    run: (runtime: SqliteApplicationRuntime, filename: string) => void,
    logger: AuditFailureLoggerPort = { log: () => undefined }
): void => {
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
        `);
    } finally {
        bootstrap.close();
    }

    const runtime = new SqliteApplicationRuntime(filename, undefined, logger);

    try {
        run(runtime, filename);
    } finally {
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
