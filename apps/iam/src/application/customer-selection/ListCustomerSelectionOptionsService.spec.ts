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
import { ListCustomerSelectionOptionsService } from './ListCustomerSelectionOptionsService';

const ISSUER = 'https://idp.example.test/realms/customer';
const CONNECTION_ID = 'keycloak-alpha';
const CLOCK_UNCERTAINTY_MS = 1_000;

describe('ListCustomerSelectionOptionsService', () => {
    it('derives eligibility from the browser-bound context and keeps successful reads unaudited', () => {
        withSelectionFixture(fixture => {
            expect(fixture.service.execute(fixture.command())).toEqual({
                status: 'listed',
                page: {
                    items: [{ id: '1000000001', label: 'Customer Alpha' }],
                    pagination: { page: 1, page_size: 25, total_items: 1, total_pages: 1 },
                },
            });
            expect(readAuditEvents(fixture.connection)).toEqual([]);
            expect(readOutboxPayloads(fixture.connection)).toEqual([]);
        });
    });

    it('uses one generic audited denial for malformed, wrong-browser and unavailable contexts', () => {
        withSelectionFixture(fixture => {
            const malformed = fixture.service.execute({
                ...fixture.command(),
                ticket: 'synthetic-invalid-ticket-value',
            });
            const wrongBrowserBinding = fixture.credentials.issue().value;
            const wrongBrowser = fixture.service.execute({
                ...fixture.command(),
                browserBindingToken: wrongBrowserBinding,
            });

            expect(malformed).toEqual({ status: 'unavailable', auditPersisted: true });
            expect(wrongBrowser).toEqual({ status: 'unavailable', auditPersisted: true });

            const events = readAuditEvents(fixture.connection);
            expect(events).toHaveLength(2);
            const outboxPayloads = readOutboxPayloads(fixture.connection);
            expect(outboxPayloads).toHaveLength(2);
            expect(events).toEqual(
                expect.arrayContaining([
                    expect.objectContaining({
                        action: 'authentication.customer_selection.list_denied',
                        reason_code: 'selection-context-unavailable',
                        actor_kind: 'system',
                        actor_id: 'iam',
                        subject_id: null,
                        customer_id: null,
                    }),
                ])
            );
            expect(JSON.stringify(events)).not.toContain('synthetic-invalid-ticket-value');
            expect(JSON.stringify(events)).not.toContain(fixture.ticket.value);
            expect(JSON.stringify(events)).not.toContain(fixture.browserBinding.value);
            expect(JSON.stringify(outboxPayloads)).not.toContain('synthetic-invalid-ticket-value');
            expect(JSON.stringify(outboxPayloads)).not.toContain(fixture.ticket.value);
            expect(JSON.stringify(outboxPayloads)).not.toContain(fixture.browserBinding.value);
            expect(JSON.stringify(outboxPayloads)).not.toContain(wrongBrowserBinding);

            expect(fixture.service.execute(fixture.command()).status).toBe('listed');
        });
    });

    it('returns a later empty eligibility page without recording a repeated login denial', () => {
        withSelectionFixture(fixture => {
            fixture.connection.prepare('DELETE FROM customer_memberships WHERE user_id = ?').run('user-1');

            expect(fixture.service.execute(fixture.command())).toEqual({
                status: 'listed',
                page: {
                    items: [],
                    pagination: { page: 1, page_size: 25, total_items: 0, total_pages: 0 },
                },
            });
            expect(readAuditEvents(fixture.connection)).toEqual([]);
            expect(readOutboxPayloads(fixture.connection)).toEqual([]);
            expect(readOutboxPayloads(fixture.connection)).toEqual([]);
        });
    });

    it('audits expired and epoch-stale contexts with the same safe outcome', () => {
        withSelectionFixture(fixture => {
            fixture.setNowSeconds(400);
            expect(fixture.service.execute(fixture.command())).toEqual({
                status: 'unavailable',
                auditPersisted: true,
            });

            fixture.setNowSeconds(100);
            fixture.connection.prepare('UPDATE users SET security_epoch = 1 WHERE user_id = ?').run('user-1');
            expect(fixture.service.execute(fixture.command())).toEqual({
                status: 'unavailable',
                auditPersisted: true,
            });

            const events = readAuditEvents(fixture.connection);
            expect(events).toHaveLength(2);
            expect(events.map(event => [event.action, event.reason_code])).toEqual([
                ['authentication.customer_selection.list_denied', 'selection-context-unavailable'],
                ['authentication.customer_selection.list_denied', 'selection-context-unavailable'],
            ]);
        });
    });

    it.each([
        { nowSeconds: 308, expectedStatus: 'listed' as const },
        { nowSeconds: 309, expectedStatus: 'unavailable' as const },
    ])(
        'requires a fresh proof at the conservative $nowSeconds-second boundary while the context remains live',
        ({ nowSeconds, expectedStatus }) => {
            withSelectionFixture(fixture => {
                fixture.setNowSeconds(nowSeconds);

                expect(fixture.service.execute(fixture.command()).status).toBe(expectedStatus);
                expect(readAuditEvents(fixture.connection)).toHaveLength(expectedStatus === 'listed' ? 0 : 1);
                expect(readOutboxPayloads(fixture.connection)).toHaveLength(expectedStatus === 'listed' ? 0 : 1);
            });
        }
    );

    it('validates bounded numbered paging before querying the context', () => {
        withSelectionFixture(fixture => {
            expect(() => fixture.service.execute({ ...fixture.command(), page_size: 9 })).toThrow(
                'Customer-selection page request is invalid.'
            );
            expect(() => fixture.service.execute({ ...fixture.command(), page: Number.MAX_SAFE_INTEGER })).toThrow(
                'Customer-selection page request is invalid.'
            );
            expect(readAuditEvents(fixture.connection)).toEqual([]);
        });
    });

    it('keeps the generic denial when the required audit write is unavailable', () => {
        withSelectionFixture(fixture => {
            fixture.connection.exec(`
                CREATE TRIGGER reject_selection_audit
                BEFORE INSERT ON audit_events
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
            expect(readAuditEvents(fixture.connection)).toEqual([]);
        });
    });
});

interface SelectionFixture {
    readonly connection: Database.Database;
    readonly credentials: NodeSelectionCredentialAdapter;
    readonly ticket: ReturnType<NodeSelectionCredentialAdapter['issue']>;
    readonly browserBinding: ReturnType<NodeSelectionCredentialAdapter['issue']>;
    readonly service: ListCustomerSelectionOptionsService;
    readonly command: () => Parameters<ListCustomerSelectionOptionsService['execute']>[0];
    setNowSeconds(value: number): void;
}

const withSelectionFixture = (run: (fixture: SelectionFixture) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-selection-list-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        const connection = bootstrap.connectionForInfrastructure;
        seedIdentity(connection);
        seedEligibleCustomer(connection);
        const runtime = new SqliteApplicationRuntime(filename);

        try {
            const credentials = new NodeSelectionCredentialAdapter();
            const ticket = credentials.issue();
            const browserBinding = credentials.issue();
            let nowSeconds = 100;
            const contextId = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ad');

            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.createPendingContext({
                        contextId,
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
                                authenticated_at_ms: 10_000,
                            },
                            timestampPrecisionMs: 1_000,
                        },
                        createdAtMs: 100_000,
                        expiresAtMs: 400_000,
                    })
                )
            ).toBe(true);

            const service = new ListCustomerSelectionOptionsService(
                runtime,
                credentials,
                { now: () => parseUnixTimestampSeconds(nowSeconds) },
                new CatalogCustomerSelectionAuditEventFactoryAdapter(new NodeUuidV7Adapter()),
                CLOCK_UNCERTAINTY_MS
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
                    auditContext: { origin: 'internal' },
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

const seedEligibleCustomer = (connection: Database.Database): void => {
    connection
        .prepare(
            'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
        )
        .run('1000000001', 'Customer Alpha', 'active', 1, 1);
    connection
        .prepare(
            'INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
        )
        .run('user-1', '1000000001', 'active', 1, 1);
    connection
        .prepare(
            'INSERT INTO customer_oidc_connection_approvals (customer_id, connection_id, issuer, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?)'
        )
        .run('1000000001', CONNECTION_ID, ISSUER, 'active', 1, 1);
    connection
        .prepare(
            'INSERT INTO customer_human_authentication_policies (customer_id, required_assurance_profile, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
        )
        .run('1000000001', 'webauthn_uv_v1', 'active', 1, 1);
};

const readAuditEvents = (connection: Database.Database) =>
    connection
        .prepare('SELECT action, reason_code, actor_kind, actor_id, subject_id, customer_id FROM audit_events')
        .all() as readonly {
        readonly action: string;
        readonly reason_code: string;
        readonly actor_kind: string | null;
        readonly actor_id: string | null;
        readonly subject_id: string | null;
        readonly customer_id: string | null;
    }[];

const readOutboxPayloads = (connection: Database.Database) =>
    connection
        .prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, event_id')
        .all() as readonly { readonly payload_json: string }[];
