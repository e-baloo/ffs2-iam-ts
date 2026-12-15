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
import { SqliteMigrationRunner } from '../../adapters/outbound/sqlite/SqliteMigrationRunner';
import { IAM_SQLITE_MIGRATIONS } from '../../adapters/outbound/sqlite/SqliteMigrations';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseUuidV7 } from '../../types/UuidV7';
import { RevokeCustomerSessionService } from './RevokeCustomerSessionService';

const coordinationId = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ab');

const command = (sessionId: string) => ({
    sessionId,
    auditContext: {
        origin: 'internal' as const,
        actor: { kind: 'platform-operator' as const, id: 'operator-1' },
        coordinationId,
    },
});

describe('RevokeCustomerSessionService', () => {
    it('audits the first revocation, suppresses idempotent repeats, and redacts missing session IDs', () => {
        withSeededRuntime((runtime, filename) => {
            seedSession(runtime, 'session-to-revoke');
            const service = createService(runtime);

            expect(service.execute(command('session-to-revoke'))).toEqual({
                status: 'completed',
                value: { status: 'revoked' },
            });
            expect(service.execute(command('session-to-revoke'))).toEqual({
                status: 'completed',
                value: { status: 'already-revoked' },
            });
            expect(service.execute(command('missing-session-raw-id'))).toEqual({
                status: 'denied',
                reasonCode: 'session-not-found',
                auditPersisted: true,
            });

            expect(
                runtime.runInTransaction(transaction =>
                    transaction.sessions.findCustomerSession('session-to-revoke')?.revokedAtMs
                )
            ).toBe(2_000);

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                const events = reader.connectionForInfrastructure
                    .prepare(`
                        SELECT action, reason_code, subject_type, subject_id, customer_id, coordination_id
                        FROM audit_events
                        ORDER BY occurred_at_ms, event_id
                    `)
                    .all();
                const payloads = reader.connectionForInfrastructure
                    .prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, event_id')
                    .all() as readonly { readonly payload_json: string }[];

                expect(events).toHaveLength(2);
                expect(events).toEqual(
                    expect.arrayContaining([
                        {
                            action: 'session.customer.revoked',
                            reason_code: 'completed',
                            subject_type: 'customer-session',
                            subject_id: 'user-active',
                            customer_id: '1000000001',
                            coordination_id: coordinationId,
                        },
                        {
                            action: 'session.customer.revocation_denied',
                            reason_code: 'session-not-found',
                            subject_type: null,
                            subject_id: null,
                            customer_id: null,
                            coordination_id: coordinationId,
                        },
                    ])
                );
                expect(JSON.stringify(payloads)).not.toContain('missing-session-raw-id');
                expect(JSON.stringify(payloads)).not.toContain('session-to-revoke');
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT revoked_at_ms FROM refresh_families WHERE session_id = ?')
                        .get('session-to-revoke')
                ).toEqual({ revoked_at_ms: 2_000 });
            } finally {
                reader.close();
            }
        });
    });

    it('rolls back a revocation when its required audit write fails', () => {
        withSeededRuntime((runtime, filename) => {
            seedSession(runtime, 'session-audit-failure');
            const triggerConnection = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                triggerConnection.connectionForInfrastructure.exec(`
                    CREATE TRIGGER reject_session_revocation_audit
                    BEFORE INSERT ON audit_events
                    WHEN NEW.action = 'session.customer.revoked'
                    BEGIN
                        SELECT RAISE(FAIL, 'audit store unavailable');
                    END;
                `);
            } finally {
                triggerConnection.close();
            }

            expect(() => createService(runtime).execute(command('session-audit-failure'))).toThrow(
                'audit store unavailable'
            );
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.sessions.findCustomerSession('session-audit-failure')?.revokedAtMs
                )
            ).toBeNull();
            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT revoked_at_ms FROM refresh_families WHERE session_id = ?')
                        .get('session-audit-failure')
                ).toEqual({ revoked_at_ms: null });
            } finally {
                reader.close();
            }
        });
    });
});

const createService = (runtime: SqliteApplicationRuntime): RevokeCustomerSessionService =>
    new RevokeCustomerSessionService(
        runtime,
        { now: () => parseUnixTimestampSeconds(2) },
        new CatalogCustomerSessionAuditEventFactoryAdapter(new NodeUuidV7Adapter())
    );

const seedSession = (runtime: SqliteApplicationRuntime, sessionId: string): void => {
    const credentials = new NodeRefreshCredentialAdapter();
    const refreshCredential = credentials.issue();
    expect(
        runtime.runInTransaction(transaction => {
            const created = transaction.sessions.createCustomerSession({
                sessionId,
                userId: 'user-active',
                customerId: '1000000001',
                createdAtMs: 1_000,
                idleTimeoutMs: 2_000,
                absoluteExpiresAtMs: 10_000,
                authenticationConnectionId: null,
                authenticationEvidence: null,
            });
            const family = transaction.sessions.createCustomerRefreshFamily({
                familyId: '018f47a2-7b3c-7def-8abc-1234567890ac',
                sessionId,
                initialCredentialDigest: refreshCredential.digest,
                nowMs: 1_000,
                credentialLifetimeMs: 8_000,
            });

            return created && family.status === 'created';
        })
    ).toBe(true);
};

const withSeededRuntime = (run: (runtime: SqliteApplicationRuntime, filename: string) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-revoke-customer-session-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        bootstrap.connectionForInfrastructure.exec(`
            INSERT INTO users (user_id, status, created_at_ms, updated_at_ms)
            VALUES ('user-active', 'active', 1, 1);
            INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
            VALUES ('1000000001', 'Customer Alpha', 'active', 1, 1);
            INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms)
            VALUES ('user-active', '1000000001', 'active', 1, 1);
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
