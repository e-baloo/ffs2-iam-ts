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
import type Database from 'better-sqlite3';
import { describe, expect, it } from 'vitest';
import { CatalogCustomerSelectionAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogCustomerSelectionAuditEventFactoryAdapter';
import { NodeSelectionCredentialAdapter } from '../../adapters/outbound/crypto/NodeSelectionCredentialAdapter';
import { NodeUuidV7Adapter } from '../../adapters/outbound/crypto/NodeUuidV7Adapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from '../../adapters/outbound/sqlite/SqliteMigrations';
import { SqliteMigrationRunner } from '../../adapters/outbound/sqlite/SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseUuidV7 } from '../../types/UuidV7';
import { CancelCustomerSelectionContextService } from './CancelCustomerSelectionContextService';

const ISSUER = 'https://idp.example.test/realms/customer';
const CONNECTION_ID = 'keycloak-alpha';
const CONTEXT_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ad');
const COORDINATION_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ae');

describe('CancelCustomerSelectionContextService', () => {
    it('cancels a pending context with its audit event in the same transaction', () => {
        withCancellationFixture(fixture => {
            expect(fixture.service.execute(fixture.command())).toEqual({ status: 'cancelled' });
            expect(readContextStatus(fixture.connection)).toEqual({ status: 'cancelled', consumed_at_ms: 100_000 });

            expect(readAuditEvents(fixture.connection)).toEqual([
                expect.objectContaining({
                    action: 'authentication.customer_selection.context_cancelled',
                    reason_code: 'completed',
                    origin: 'internal',
                    actor_kind: 'user',
                    actor_id: 'user-1',
                    subject_type: 'customer-selection-context',
                    subject_id: CONTEXT_ID,
                    customer_id: null,
                    coordination_id: COORDINATION_ID,
                }),
            ]);

            const outboxPayloads = readOutboxPayloads(fixture.connection);
            expect(outboxPayloads).toHaveLength(1);
            const serializedEvidence = JSON.stringify({ events: readAuditEvents(fixture.connection), outboxPayloads });
            expect(serializedEvidence).not.toContain(fixture.ticket.value);
            expect(serializedEvidence).not.toContain(fixture.ticket.digest);
            expect(serializedEvidence).not.toContain(fixture.browserBinding.value);
            expect(serializedEvidence).not.toContain(fixture.browserBinding.digest);
            expect(serializedEvidence).not.toContain(ISSUER);
            expect(serializedEvidence).not.toContain('opaque-subject-1');
            expect(serializedEvidence).not.toContain('webauthn');
        });
    });

    it('returns one generic denial for malformed, wrong-browser and already-cancelled contexts', () => {
        withCancellationFixture(fixture => {
            expect(
                fixture.service.execute({
                    ...fixture.command(),
                    ticket: 'synthetic-invalid-ticket-value',
                })
            ).toEqual({ status: 'unavailable', auditPersisted: true });

            const wrongBrowserBinding = fixture.credentials.issue().value;
            expect(
                fixture.service.execute({
                    ...fixture.command(),
                    browserBindingToken: wrongBrowserBinding,
                })
            ).toEqual({ status: 'unavailable', auditPersisted: true });
            expect(readContextStatus(fixture.connection)?.status).toBe('pending');

            expect(fixture.service.execute(fixture.command())).toEqual({ status: 'cancelled' });
            expect(fixture.service.execute(fixture.command())).toEqual({
                status: 'unavailable',
                auditPersisted: true,
            });

            const events = readAuditEvents(fixture.connection);
            expect(events).toHaveLength(4);
            expect(events.filter(event => event.action === 'authentication.customer_selection.context_cancelled'))
                .toHaveLength(1);
            expect(
                events.filter(
                    event => event.action === 'authentication.customer_selection.context_cancellation_denied'
                )
            ).toHaveLength(3);
            expect(
                events
                    .filter(event => event.action === 'authentication.customer_selection.context_cancellation_denied')
                    .every(
                        event =>
                            event.reason_code === 'selection-context-unavailable' &&
                            event.actor_kind === 'system' &&
                            event.actor_id === 'iam' &&
                            event.subject_id === null &&
                            event.customer_id === null
                    )
            ).toBe(true);

            const serializedEvidence = JSON.stringify({ events, outboxPayloads: readOutboxPayloads(fixture.connection) });
            expect(serializedEvidence).not.toContain('synthetic-invalid-ticket-value');
            expect(serializedEvidence).not.toContain(fixture.ticket.value);
            expect(serializedEvidence).not.toContain(fixture.ticket.digest);
            expect(serializedEvidence).not.toContain(fixture.browserBinding.value);
            expect(serializedEvidence).not.toContain(fixture.browserBinding.digest);
            expect(serializedEvidence).not.toContain(wrongBrowserBinding);
        });
    });

    it('denies an expired context without changing its terminal state', () => {
        withCancellationFixture(fixture => {
            fixture.setNowSeconds(400);

            expect(fixture.service.execute(fixture.command())).toEqual({
                status: 'unavailable',
                auditPersisted: true,
            });
            expect(readContextStatus(fixture.connection)?.status).toBe('pending');
            expect(readAuditEvents(fixture.connection)).toEqual([
                expect.objectContaining({
                    action: 'authentication.customer_selection.context_cancellation_denied',
                    reason_code: 'selection-context-unavailable',
                    actor_kind: 'system',
                    actor_id: 'iam',
                    subject_id: null,
                }),
            ]);
        });
    });

    it('denies an epoch-stale context without revealing or cancelling it', () => {
        withCancellationFixture(fixture => {
            fixture.connection.prepare('UPDATE users SET security_epoch = 1 WHERE user_id = ?').run('user-1');

            expect(fixture.service.execute(fixture.command())).toEqual({
                status: 'unavailable',
                auditPersisted: true,
            });
            expect(readContextStatus(fixture.connection)?.status).toBe('pending');
            expect(readAuditEvents(fixture.connection)).toEqual([
                expect.objectContaining({
                    action: 'authentication.customer_selection.context_cancellation_denied',
                    reason_code: 'selection-context-unavailable',
                    actor_kind: 'system',
                    actor_id: 'iam',
                    subject_id: null,
                }),
            ]);
        });
    });

    it('rolls cancellation back when the required success audit write fails', () => {
        withCancellationFixture(fixture => {
            fixture.connection.exec(`
                CREATE TRIGGER reject_selection_cancellation_audit
                BEFORE INSERT ON audit_events
                WHEN NEW.action = 'authentication.customer_selection.context_cancelled'
                BEGIN
                    SELECT RAISE(FAIL, 'audit store unavailable');
                END;
            `);

            expect(() => fixture.service.execute(fixture.command())).toThrow('audit store unavailable');
            expect(readContextStatus(fixture.connection)).toEqual({ status: 'pending', consumed_at_ms: null });
            expect(readAuditEvents(fixture.connection)).toEqual([]);
            expect(readOutboxPayloads(fixture.connection)).toEqual([]);
        });
    });

    it('keeps the generic denial when its audit write is unavailable', () => {
        withCancellationFixture(fixture => {
            fixture.connection.exec(`
                CREATE TRIGGER reject_selection_cancellation_denial_audit
                BEFORE INSERT ON audit_events
                WHEN NEW.action = 'authentication.customer_selection.context_cancellation_denied'
                BEGIN
                    SELECT RAISE(FAIL, 'audit store unavailable');
                END;
            `);

            expect(
                fixture.service.execute({
                    ...fixture.command(),
                    ticket: 'synthetic-invalid-ticket-value',
                })
            ).toEqual({ status: 'unavailable', auditPersisted: false });
            expect(readContextStatus(fixture.connection)?.status).toBe('pending');
            expect(readAuditEvents(fixture.connection)).toEqual([]);
            expect(readOutboxPayloads(fixture.connection)).toEqual([]);
        });
    });
});

interface CancellationFixture {
    readonly connection: Database.Database;
    readonly credentials: NodeSelectionCredentialAdapter;
    readonly ticket: ReturnType<NodeSelectionCredentialAdapter['issue']>;
    readonly browserBinding: ReturnType<NodeSelectionCredentialAdapter['issue']>;
    readonly service: CancelCustomerSelectionContextService;
    readonly command: () => Parameters<CancelCustomerSelectionContextService['execute']>[0];
    setNowSeconds(value: number): void;
}

const withCancellationFixture = (run: (fixture: CancellationFixture) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-selection-cancel-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        const connection = bootstrap.connectionForInfrastructure;
        seedIdentity(connection);
        const runtime = new SqliteApplicationRuntime(filename);

        try {
            const credentials = new NodeSelectionCredentialAdapter();
            const ticket = credentials.issue();
            const browserBinding = credentials.issue();
            let nowSeconds = 100;

            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.createPendingContext({
                        contextId: CONTEXT_ID,
                        ticketDigest: ticket.digest,
                        browserBindingDigest: browserBinding.digest,
                        userId: 'user-1',
                        issuer: ISSUER,
                        subject: 'opaque-subject-1',
                        connectionId: CONNECTION_ID,
                        userSecurityEpoch: 0,
                        authenticationEvidence: {
                            proof: {
                                version: 1,
                                method: 'webauthn',
                                uv: true,
                                authenticated_at_ms: 90_000,
                            },
                            timestampPrecisionMs: 1_000,
                        },
                        createdAtMs: 100_000,
                        expiresAtMs: 400_000,
                    })
                )
            ).toBe(true);

            const service = new CancelCustomerSelectionContextService(
                runtime,
                credentials,
                { now: () => parseUnixTimestampSeconds(nowSeconds) },
                new CatalogCustomerSelectionAuditEventFactoryAdapter(new NodeUuidV7Adapter())
            );

            run({
                connection,
                credentials,
                ticket,
                browserBinding,
                service,
                command: () => ({
                    ticket: ticket.value,
                    browserBindingToken: browserBinding.value,
                    auditContext: { origin: 'internal', coordinationId: COORDINATION_ID },
                }),
                setNowSeconds: value => {
                    nowSeconds = value;
                },
            });
        } finally {
            runtime.onApplicationShutdown();
        }
    } finally {
        bootstrap.close();
        rmSync(directory, { recursive: true, force: true });
    }
};

const seedIdentity = (connection: Database.Database): void => {
    connection
        .prepare('INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?)')
        .run('user-1', 'active', 1, 1);
    connection
        .prepare('INSERT INTO external_identities (issuer, subject, user_id, created_at_ms) VALUES (?, ?, ?, ?)')
        .run(ISSUER, 'opaque-subject-1', 'user-1', 1);
};

const readContextStatus = (connection: Database.Database) =>
    connection
        .prepare('SELECT status, consumed_at_ms FROM customer_selection_contexts WHERE context_id = ?')
        .get(CONTEXT_ID) as { readonly status: string; readonly consumed_at_ms: number | null } | undefined;

const readAuditEvents = (connection: Database.Database) =>
    connection
        .prepare(`
            SELECT action, reason_code, origin, actor_kind, actor_id, subject_type, subject_id, customer_id, coordination_id
            FROM audit_events
            ORDER BY rowid
        `)
        .all() as readonly {
        readonly action: string;
        readonly reason_code: string;
        readonly origin: string;
        readonly actor_kind: string | null;
        readonly actor_id: string | null;
        readonly subject_type: string | null;
        readonly subject_id: string | null;
        readonly customer_id: string | null;
        readonly coordination_id: string | null;
    }[];

const readOutboxPayloads = (connection: Database.Database) =>
    connection
        .prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, event_id')
        .all() as readonly { readonly payload_json: string }[];
