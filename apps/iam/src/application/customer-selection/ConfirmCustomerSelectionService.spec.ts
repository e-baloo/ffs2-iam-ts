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
import { describe, expect, it, vi } from 'vitest';
import { CatalogCustomerSelectionAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogCustomerSelectionAuditEventFactoryAdapter';
import { CatalogCustomerSessionAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogCustomerSessionAuditEventFactoryAdapter';
import { DefaultConfigAdapter } from '../../adapters/outbound/config/DefaultConfigAdapter';
import { Iso8601DurationParserAdapter } from '../../adapters/outbound/durations/Iso8601DurationParserAdapter';
import { NodeRefreshCredentialAdapter } from '../../adapters/outbound/crypto/NodeRefreshCredentialAdapter';
import { NodeSelectionCredentialAdapter } from '../../adapters/outbound/crypto/NodeSelectionCredentialAdapter';
import { NodeUuidV7Adapter } from '../../adapters/outbound/crypto/NodeUuidV7Adapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from '../../adapters/outbound/sqlite/SqliteMigrations';
import { SqliteMigrationRunner } from '../../adapters/outbound/sqlite/SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseUuidV7 } from '../../types/UuidV7';
import type { CustomerAccessTokenClaims } from '../ports/CustomerAccessTokenPort';
import { ConfirmCustomerSelectionService } from './ConfirmCustomerSelectionService';

const ISSUER = 'https://idp.example.test/realms/customer';
const CONNECTION_ID = 'keycloak-alpha';
const CONTEXT_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ad');
const COORDINATION_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ae');
const CUSTOMER_ALPHA = '1000000001';
const CUSTOMER_BETA = '1000000002';

describe('ConfirmCustomerSelectionService', () => {
    it('confirms one eligible customer and atomically creates the session, refresh family and both audit events', async () => {
        await withConfirmationFixture(async fixture => {
            const result = await fixture.service.execute(fixture.command({ customerId: CUSTOMER_ALPHA }));

            expect(result).toMatchObject({
                status: 'confirmed',
                value: {
                    accessToken: 'synthetic-iam-access-token',
                    accessTokenExpiresAtMs: 3_800_000,
                    sessionId: expect.stringMatching(/^[0-9a-f-]{36}$/),
                    refreshCredential: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
                    refreshCredentialExpiresAtMs: 3_800_000,
                },
            });
            if (result.status !== 'confirmed') {
                throw new Error('Expected customer selection confirmation.');
            }
            expect(fixture.accessTokens.issueCustomerAccessToken).toHaveBeenCalledExactlyOnceWith({
                userId: 'user-1',
                sessionId: result.value.sessionId,
                customerId: CUSTOMER_ALPHA,
                userSecurityEpoch: 0,
                issuedAtSeconds: parseUnixTimestampSeconds(200),
                notBeforeSeconds: parseUnixTimestampSeconds(200),
                expiresAtSeconds: parseUnixTimestampSeconds(3_800),
            });

            expect(fixture.contextStatus()).toEqual({ status: 'confirmed', consumed_at_ms: 200_000 });
            expect(
                fixture.runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession(result.value.sessionId))
            ).toMatchObject({
                userId: 'user-1',
                customerId: CUSTOMER_ALPHA,
                createdAtMs: 200_000,
                idleTimeoutMs: 3_600_000,
                absoluteExpiresAtMs: 3_800_000,
                authenticationEvidence: {
                    proof: {
                        version: 1,
                        method: 'webauthn',
                        uv: true,
                        authenticated_at_ms: 190_000,
                    },
                    timestampPrecisionMs: 1_000,
                },
            });

            expect(readAuditEvents(fixture.connection).map(event => event.action)).toEqual([
                'authentication.customer_selection.confirmed',
                'session.customer.created',
            ]);
            expect(readAuditEvents(fixture.connection)).toEqual(
                expect.arrayContaining([
                    expect.objectContaining({
                        action: 'authentication.customer_selection.confirmed',
                        reason_code: 'completed',
                        actor_kind: 'user',
                        actor_id: 'user-1',
                        subject_type: 'customer-selection-context',
                        subject_id: CONTEXT_ID,
                        customer_id: CUSTOMER_ALPHA,
                    }),
                    expect.objectContaining({
                        action: 'session.customer.created',
                        actor_kind: 'user',
                        actor_id: 'user-1',
                        customer_id: CUSTOMER_ALPHA,
                    }),
                ])
            );

            const refreshRows = fixture.connection
                .prepare('SELECT credential_digest, expires_at_ms FROM refresh_credentials')
                .all() as readonly { readonly credential_digest: string; readonly expires_at_ms: number }[];
            expect(refreshRows).toEqual([
                {
                    credential_digest: fixture.refreshCredentials.digest(result.value.refreshCredential),
                    expires_at_ms: 3_800_000,
                },
            ]);

            const outboxPayloads = readOutboxPayloads(fixture.connection);
            expect(outboxPayloads).toHaveLength(2);
            const serializedEvidence = JSON.stringify({
                events: readAuditEvents(fixture.connection),
                outboxPayloads,
            });
            expect(serializedEvidence).not.toContain(result.value.sessionId);
            expect(serializedEvidence).not.toContain(result.value.accessToken);
            expect(serializedEvidence).not.toContain(result.value.refreshCredential);
            expect(serializedEvidence).not.toContain(fixture.refreshCredentials.digest(result.value.refreshCredential));
            expect(serializedEvidence).not.toContain(fixture.ticket.value);
            expect(serializedEvidence).not.toContain(fixture.ticket.digest);
            expect(serializedEvidence).not.toContain(fixture.browserBinding.value);
            expect(serializedEvidence).not.toContain(fixture.browserBinding.digest);
            expect(serializedEvidence).not.toContain(ISSUER);
            expect(serializedEvidence).not.toContain('opaque-subject-1');
        });
    });

    it('auto-confirms exactly one current eligible customer', async () => {
        await withConfirmationFixture(async fixture => {
            const automatic = await fixture.service.execute(fixture.command());
            expect(automatic).toMatchObject({ status: 'confirmed' });
            expect(fixture.contextStatus()?.status).toBe('confirmed');
            expect(countRows(fixture.connection, 'sessions')).toBe(1);
            expect(readAuditEvents(fixture.connection).map(event => event.action)).toEqual([
                'authentication.customer_selection.confirmed',
                'session.customer.created',
            ]);
        });
    });

    it('does not consume the context or create a session when IAM access-token signing fails', async () => {
        await withConfirmationFixture(async fixture => {
            fixture.accessTokens.issueCustomerAccessToken.mockRejectedValue(new Error('synthetic-signer-outage'));

            await expect(
                fixture.service.execute(fixture.command({ customerId: CUSTOMER_ALPHA }))
            ).rejects.toThrow('synthetic-signer-outage');
            expect(fixture.contextStatus()?.status).toBe('pending');
            expect(countRows(fixture.connection, 'sessions')).toBe(0);
            expect(countRows(fixture.connection, 'refresh_families')).toBe(0);
            expect(countRows(fixture.connection, 'refresh_credentials')).toBe(0);
            expect(readAuditEvents(fixture.connection)).toEqual([]);
            expect(readOutboxPayloads(fixture.connection)).toEqual([]);
        });
    });

    it('returns refreshed choices without consuming the context when automatic confirmation finds several', async () => {
        await withConfirmationFixture(async fixture => {
            fixture.addEligibleCustomer(CUSTOMER_BETA, 'Customer Beta');

            const multiple = await fixture.service.execute(fixture.command());

            expect(multiple).toEqual({
                status: 'selection-required',
                options: {
                    items: [
                        { id: CUSTOMER_ALPHA, label: 'Customer Alpha' },
                        { id: CUSTOMER_BETA, label: 'Customer Beta' },
                    ],
                    pagination: { page: 1, page_size: 25, total_items: 2, total_pages: 1 },
                },
            });

            expect(fixture.contextStatus()?.status).toBe('pending');
            expect(countRows(fixture.connection, 'sessions')).toBe(0);
            expect(fixture.accessTokens.issueCustomerAccessToken).not.toHaveBeenCalled();
            expect(readAuditEvents(fixture.connection)).toEqual([]);
            expect(readOutboxPayloads(fixture.connection)).toEqual([]);
        });
    });

    it('auto-confirms the preselected customer when another becomes eligible during asynchronous preparation', async () => {
        await withConfirmationFixture(async fixture => {
            fixture.accessTokens.issueCustomerAccessToken.mockImplementation(async () => {
                fixture.addEligibleCustomer(CUSTOMER_BETA, 'Customer Beta');

                return 'synthetic-iam-access-token';
            });

            const result = await fixture.service.execute(fixture.command());

            if (result.status !== 'confirmed') {
                throw new Error('Expected the preselected customer to be confirmed.');
            }

            expect(fixture.contextStatus()).toEqual({ status: 'confirmed', consumed_at_ms: 200_000 });
            expect(countRows(fixture.connection, 'sessions')).toBe(1);
            expect(countRows(fixture.connection, 'refresh_families')).toBe(1);
            expect(countRows(fixture.connection, 'refresh_credentials')).toBe(1);
            expect(fixture.accessTokens.issueCustomerAccessToken).toHaveBeenCalledOnce();
            expect(
                fixture.runtime.runInTransaction(transaction =>
                    transaction.sessions.findCustomerSession(result.value.sessionId)
                )
            ).toMatchObject({ customerId: CUSTOMER_ALPHA });
            expect(readAuditEvents(fixture.connection).map(event => [event.action, event.customer_id])).toEqual([
                ['authentication.customer_selection.confirmed', CUSTOMER_ALPHA],
                ['session.customer.created', CUSTOMER_ALPHA],
            ]);
            expect(readOutboxPayloads(fixture.connection)).toHaveLength(2);
        });
    });

    it('denies invalid or no-longer-eligible choices without consuming the context or logging the attempted customer', async () => {
        await withConfirmationFixture(async fixture => {
            const invalid = await fixture.service.execute(fixture.command({ customerId: 'invalid-customer-id' }));
            expect(invalid).toEqual({
                status: 'denied',
                reasonCode: 'invalid-command',
                auditPersisted: true,
            });

            const unavailableCustomer = await fixture.service.execute(
                fixture.command({ customerId: CUSTOMER_BETA })
            );
            expect(unavailableCustomer).toEqual({
                status: 'denied',
                reasonCode: 'customer-not-eligible',
                auditPersisted: true,
            });
            expect(fixture.contextStatus()?.status).toBe('pending');
            expect(countRows(fixture.connection, 'sessions')).toBe(0);

            const events = readAuditEvents(fixture.connection);
            expect(events.map(event => event.reason_code)).toEqual(['invalid-command', 'customer-not-eligible']);
            expect(events.every(event => event.actor_kind === 'user' && event.actor_id === 'user-1')).toBe(true);
            expect(events.every(event => event.subject_id === CONTEXT_ID && event.customer_id === null)).toBe(true);
            expect(JSON.stringify({ events, outboxPayloads: readOutboxPayloads(fixture.connection) })).not.toContain(
                CUSTOMER_BETA
            );
        });
    });

    it('denies a stale proof while the context is still pending and before session creation', async () => {
        await withConfirmationFixture(async fixture => {
            fixture.setNowSeconds(499);

            expect(await fixture.service.execute(fixture.command({ customerId: CUSTOMER_ALPHA }))).toEqual({
                status: 'denied',
                reasonCode: 'selection-context-unavailable',
                auditPersisted: true,
            });
            expect(fixture.contextStatus()?.status).toBe('pending');
            expect(countRows(fixture.connection, 'sessions')).toBe(0);
            expect(fixture.accessTokens.issueCustomerAccessToken).not.toHaveBeenCalled();
            expect(readAuditEvents(fixture.connection)).toEqual([
                expect.objectContaining({
                    action: 'authentication.customer_selection.confirmation_denied',
                    reason_code: 'selection-context-unavailable',
                    actor_kind: 'user',
                    actor_id: 'user-1',
                    subject_id: CONTEXT_ID,
                    customer_id: null,
                }),
            ]);
        });
    });

    it('accepts Keycloak second-precision proof at the conservative 299-second edge after token signing', async () => {
        await withConfirmationFixture(async fixture => {
            fixture.accessTokens.issueCustomerAccessToken.mockImplementation(async () => {
                fixture.setNowSeconds(489);

                return 'synthetic-iam-access-token';
            });

            const result = await fixture.service.execute(fixture.command({ customerId: CUSTOMER_ALPHA }));

            if (result.status !== 'confirmed') {
                throw new Error('Expected proof just inside the conservative freshness boundary to be accepted.');
            }

            expect(fixture.contextStatus()).toEqual({ status: 'confirmed', consumed_at_ms: 489_000 });
            expect(countRows(fixture.connection, 'sessions')).toBe(1);
            expect(countRows(fixture.connection, 'refresh_families')).toBe(1);
            expect(countRows(fixture.connection, 'refresh_credentials')).toBe(1);
            expect(
                fixture.runtime.runInTransaction(transaction =>
                    transaction.sessions.findCustomerSession(result.value.sessionId)
                )
            ).toMatchObject({ customerId: CUSTOMER_ALPHA });
            expect(readAuditEvents(fixture.connection).map(event => event.action)).toEqual([
                'authentication.customer_selection.confirmed',
                'session.customer.created',
            ]);
        });
    });

    it('denies proof at the five-minute auth_time boundary during signing before committing the session', async () => {
        await withConfirmationFixture(async fixture => {
            fixture.accessTokens.issueCustomerAccessToken.mockImplementation(async () => {
                fixture.setNowSeconds(490);

                return 'synthetic-iam-access-token';
            });

            expect(await fixture.service.execute(fixture.command({ customerId: CUSTOMER_ALPHA }))).toEqual({
                status: 'denied',
                reasonCode: 'selection-context-unavailable',
                auditPersisted: true,
            });
            expect(fixture.contextStatus()).toEqual({ status: 'pending', consumed_at_ms: null });
            expect(countRows(fixture.connection, 'sessions')).toBe(0);
            expect(countRows(fixture.connection, 'refresh_families')).toBe(0);
            expect(countRows(fixture.connection, 'refresh_credentials')).toBe(0);
            expect(readAuditEvents(fixture.connection)).toEqual([
                expect.objectContaining({
                    action: 'authentication.customer_selection.confirmation_denied',
                    reason_code: 'selection-context-unavailable',
                    actor_kind: 'user',
                    actor_id: 'user-1',
                    subject_id: CONTEXT_ID,
                    customer_id: null,
                }),
            ]);
            expect(readOutboxPayloads(fixture.connection)).toHaveLength(1);
        });
    });

    it('revalidates eligibility after asynchronous customer-config reads and keeps a changed context pending', async () => {
        await withConfirmationFixture(async fixture => {
            const confirmation = fixture.service.execute(
                fixture.command({ customerId: CUSTOMER_ALPHA })
            );
            fixture.connection
                .prepare("UPDATE customer_memberships SET status = 'suspended' WHERE user_id = ? AND customer_id = ?")
                .run('user-1', CUSTOMER_ALPHA);

            expect(await confirmation).toEqual({
                status: 'denied',
                reasonCode: 'customer-not-eligible',
                auditPersisted: true,
            });
            expect(fixture.contextStatus()?.status).toBe('pending');
            expect(countRows(fixture.connection, 'sessions')).toBe(0);
            expect(readAuditEvents(fixture.connection)).toEqual([
                expect.objectContaining({
                    action: 'authentication.customer_selection.confirmation_denied',
                    reason_code: 'customer-not-eligible',
                    actor_kind: 'user',
                    actor_id: 'user-1',
                    subject_id: CONTEXT_ID,
                    customer_id: null,
                }),
            ]);
        });
    });

    it('returns a generic denial for a wrong browser binding without consuming the real context', async () => {
        await withConfirmationFixture(async fixture => {
            const wrongBrowserBinding = fixture.credentials.issue().value;
            expect(
                await fixture.service.execute(
                    fixture.command({ browserBindingToken: wrongBrowserBinding, customerId: CUSTOMER_ALPHA })
                )
            ).toEqual({
                status: 'denied',
                reasonCode: 'selection-context-unavailable',
                auditPersisted: true,
            });
            expect(fixture.contextStatus()?.status).toBe('pending');
            expect(readAuditEvents(fixture.connection)).toEqual([
                expect.objectContaining({
                    action: 'authentication.customer_selection.confirmation_denied',
                    reason_code: 'selection-context-unavailable',
                    actor_kind: 'system',
                    actor_id: 'iam',
                    subject_id: null,
                    customer_id: null,
                }),
            ]);

            const serializedEvidence = JSON.stringify({
                events: readAuditEvents(fixture.connection),
                outboxPayloads: readOutboxPayloads(fixture.connection),
            });
            expect(serializedEvidence).not.toContain(wrongBrowserBinding);
            expect(serializedEvidence).not.toContain(fixture.ticket.value);
            expect(serializedEvidence).not.toContain(fixture.browserBinding.value);
        });
    });

    it('rolls back context consumption, session, refresh family and both audit events if either success event fails', async () => {
        await withConfirmationFixture(async fixture => {
            fixture.connection.exec(`
                CREATE TRIGGER reject_customer_session_success_audit
                BEFORE INSERT ON audit_events
                WHEN NEW.action = 'session.customer.created'
                BEGIN
                    SELECT RAISE(FAIL, 'audit store unavailable');
                END;
            `);

            await expect(
                fixture.service.execute(fixture.command({ customerId: CUSTOMER_ALPHA }))
            ).rejects.toThrow('audit store unavailable');
            expect(fixture.contextStatus()).toEqual({ status: 'pending', consumed_at_ms: null });
            expect(countRows(fixture.connection, 'sessions')).toBe(0);
            expect(countRows(fixture.connection, 'refresh_families')).toBe(0);
            expect(countRows(fixture.connection, 'refresh_credentials')).toBe(0);
            expect(readAuditEvents(fixture.connection)).toEqual([]);
            expect(readOutboxPayloads(fixture.connection)).toEqual([]);

            fixture.connection.exec('DROP TRIGGER reject_customer_session_success_audit');
            expect((await fixture.service.execute(fixture.command({ customerId: CUSTOMER_ALPHA })).then(result => result.status)))
                .toBe('confirmed');
        });
    });
});

interface ConfirmationFixture {
    readonly runtime: SqliteApplicationRuntime;
    readonly connection: Database.Database;
    readonly credentials: NodeSelectionCredentialAdapter;
    readonly refreshCredentials: NodeRefreshCredentialAdapter;
    readonly accessTokens: {
        readonly issueCustomerAccessToken: ReturnType<typeof vi.fn<(claims: CustomerAccessTokenClaims) => Promise<string>>>;
    };
    readonly ticket: ReturnType<NodeSelectionCredentialAdapter['issue']>;
    readonly browserBinding: ReturnType<NodeSelectionCredentialAdapter['issue']>;
    readonly service: ConfirmCustomerSelectionService;
    readonly command: (
        overrides?: Partial<Parameters<ConfirmCustomerSelectionService['execute']>[0]>
    ) => Parameters<ConfirmCustomerSelectionService['execute']>[0];
    contextStatus(): { readonly status: string; readonly consumed_at_ms: number | null } | undefined;
    addEligibleCustomer(customerId: string, label: string): void;
    setNowSeconds(value: number): void;
}

const withConfirmationFixture = async (run: (fixture: ConfirmationFixture) => Promise<void>): Promise<void> => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-selection-confirm-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        const connection = bootstrap.connectionForInfrastructure;
        seedIdentity(connection);
        insertEligibleCustomer(connection, CUSTOMER_ALPHA, 'Customer Alpha');
        const runtime = new SqliteApplicationRuntime(filename);

        try {
            const credentials = new NodeSelectionCredentialAdapter();
            const refreshCredentials = new NodeRefreshCredentialAdapter();
            const accessTokens = {
                issueCustomerAccessToken: vi.fn(async (_claims: CustomerAccessTokenClaims) => 'synthetic-iam-access-token'),
            };
            const ticket = credentials.issue();
            const browserBinding = credentials.issue();
            let nowSeconds = 200;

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
                                authenticated_at_ms: 190_000,
                            },
                            timestampPrecisionMs: 1_000,
                        },
                        createdAtMs: 200_000,
                        expiresAtMs: 500_000,
                    })
                )
            ).toBe(true);

            const service = createService(runtime, credentials, refreshCredentials, accessTokens, () => nowSeconds);

            await run({
                runtime,
                connection,
                credentials,
                refreshCredentials,
                accessTokens,
                ticket,
                browserBinding,
                service,
                command: (overrides = {}) => ({
                    ticket: ticket.value,
                    browserBindingToken: browserBinding.value,
                    auditContext: { origin: 'internal', coordinationId: COORDINATION_ID },
                    ...overrides,
                }),
                contextStatus: () => readContextStatus(connection),
                addEligibleCustomer: (customerId, label) => insertEligibleCustomer(connection, customerId, label),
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

const createService = (
    runtime: SqliteApplicationRuntime,
    selectionCredentials: NodeSelectionCredentialAdapter,
    refreshCredentials: NodeRefreshCredentialAdapter,
    accessTokens: {
        issueCustomerAccessToken: (claims: CustomerAccessTokenClaims) => Promise<string>;
    },
    nowSeconds: () => number
): ConfirmCustomerSelectionService => {
    const uuidV7 = new NodeUuidV7Adapter();

    return new ConfirmCustomerSelectionService(
        runtime,
        selectionCredentials,
        refreshCredentials,
        new DefaultConfigAdapter(),
        new Iso8601DurationParserAdapter(),
        accessTokens,
        { now: () => parseUnixTimestampSeconds(nowSeconds()) },
        uuidV7,
        new CatalogCustomerSelectionAuditEventFactoryAdapter(uuidV7),
        new CatalogCustomerSessionAuditEventFactoryAdapter(uuidV7),
        0
    );
};

const seedIdentity = (connection: Database.Database): void => {
    connection
        .prepare('INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?)')
        .run('user-1', 'active', 1, 1);
    connection
        .prepare('INSERT INTO external_identities (issuer, subject, user_id, created_at_ms) VALUES (?, ?, ?, ?)')
        .run(ISSUER, 'opaque-subject-1', 'user-1', 1);
};

const insertEligibleCustomer = (connection: Database.Database, customerId: string, label: string): void => {
    connection
        .prepare(
            'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
        )
        .run(customerId, label, 'active', 1, 1);
    connection
        .prepare(
            'INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
        )
        .run('user-1', customerId, 'active', 1, 1);
    connection
        .prepare(
            'INSERT INTO customer_oidc_connection_approvals (customer_id, connection_id, issuer, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?)'
        )
        .run(customerId, CONNECTION_ID, ISSUER, 'active', 1, 1);
    connection
        .prepare(
            'INSERT INTO customer_human_authentication_policies (customer_id, required_assurance_profile, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
        )
        .run(customerId, 'webauthn_uv_v1', 'active', 1, 1);
};

const readContextStatus = (connection: Database.Database) =>
    connection
        .prepare('SELECT status, consumed_at_ms FROM customer_selection_contexts WHERE context_id = ?')
        .get(CONTEXT_ID) as { readonly status: string; readonly consumed_at_ms: number | null } | undefined;

const readAuditEvents = (connection: Database.Database) =>
    connection
        .prepare(`
            SELECT action, reason_code, origin, actor_kind, actor_id, subject_type, subject_id, customer_id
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
    }[];

const readOutboxPayloads = (connection: Database.Database) =>
    connection
        .prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, event_id')
        .all() as readonly { readonly payload_json: string }[];

const countRows = (connection: Database.Database, table: 'sessions' | 'refresh_families' | 'refresh_credentials') =>
    (connection.prepare(`SELECT count(*) AS count FROM ${table}`).get() as { readonly count: number }).count;
