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
import type { CompletedKeycloakHumanLogin } from '../authentication/CompleteKeycloakHumanLoginCallbackService';
import { CreateCustomerSelectionContextService } from './CreateCustomerSelectionContextService';

const ISSUER = 'https://idp.example.test/realms/customer';
const SUBJECT = 'opaque-subject-1';
const CONNECTION_ID = 'keycloak-alpha';
const NOW_SECONDS = 100;
const TICKET_LIFETIME_MS = 60_000;
const CLOCK_UNCERTAINTY_MS = 1_000;

describe('CreateCustomerSelectionContextService', () => {
    it('creates a digest-only browser-bound context and commits its audit before returning credentials', () => {
        withContextFixture(fixture => {
            const result = fixture.service.execute(fixture.command());

            expect(result).toMatchObject({ status: 'created', expiresAtMs: 160_000 });
            if (result.status !== 'created') {
                throw new Error('Expected the selection context to be created.');
            }

            expect(result.ticket).not.toBe(result.browserBindingToken);
            const contexts = readContexts(fixture.connection);
            expect(contexts).toHaveLength(1);
            expect(contexts[0]).toMatchObject({
                ticket_digest: fixture.credentials.digest(result.ticket),
                browser_binding_digest: fixture.credentials.digest(result.browserBindingToken),
                status: 'pending',
                user_id: 'user-1',
                issuer: ISSUER,
                subject: SUBJECT,
                connection_id: CONNECTION_ID,
                user_security_epoch: 0,
                proof_version: 1,
                proof_method: 'webauthn',
                proof_user_verified: 1,
                authenticated_at_ms: 99_000,
                timestamp_precision_ms: 1_000,
                created_at_ms: NOW_SECONDS * 1_000,
                expires_at_ms: 160_000,
            });
            expect(
                (fixture.connection.prepare('SELECT COUNT(*) AS count FROM sessions').get() as { count: number }).count
            ).toBe(0);
            expect(contexts[0]?.context_id).toMatch(
                /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
            );

            const events = readAuditEvents(fixture.connection);
            expect(events).toEqual([
                expect.objectContaining({
                    action: 'authentication.customer_selection.context_created',
                    reason_code: 'completed',
                    actor_kind: 'user',
                    actor_id: 'user-1',
                    subject_id: contexts[0]?.context_id,
                    customer_id: null,
                }),
            ]);
            expect(readOutboxPayloads(fixture.connection)).toHaveLength(1);
            const serializedAuditEvidence = JSON.stringify({ events, outbox: readOutboxPayloads(fixture.connection) });
            expect(serializedAuditEvidence).not.toContain(result.ticket);
            expect(serializedAuditEvidence).not.toContain(result.browserBindingToken);
            expect(serializedAuditEvidence).not.toContain(fixture.credentials.digest(result.ticket));
            expect(serializedAuditEvidence).not.toContain(fixture.credentials.digest(result.browserBindingToken));
            expect(serializedAuditEvidence).not.toContain(ISSUER);
            expect(serializedAuditEvidence).not.toContain(SUBJECT);
        });
    });

    it('accepts proof at the last conservative whole-second age when creating the selection context', () => {
        withContextFixture(fixture => {
            fixture.setNowSeconds(397);

            const result = fixture.service.execute(fixture.command());

            expect(result).toMatchObject({ status: 'created', expiresAtMs: 457_000 });
            expect(readContexts(fixture.connection)).toMatchObject([{ created_at_ms: 397_000 }]);
        });
    });

    it('audits and refuses proof that became stale before selection-context creation', () => {
        withContextFixture(fixture => {
            fixture.setNowSeconds(398);

            expect(fixture.service.execute(fixture.command())).toEqual({
                status: 'denied',
                reasonCode: 'authentication-proof-stale',
                auditPersisted: true,
            });
            expect(readContexts(fixture.connection)).toEqual([]);
            expect(readAuditEvents(fixture.connection)).toEqual([
                expect.objectContaining({
                    action: 'authentication.customer_selection.context_creation_denied',
                    reason_code: 'authentication-proof-stale',
                    actor_kind: 'user',
                    actor_id: 'user-1',
                }),
            ]);
            expect(readOutboxPayloads(fixture.connection)).toHaveLength(1);
        });
    });

    it('records one initial login denial and creates no context when no customer is eligible', () => {
        withContextFixture(fixture => {
            fixture.connection.prepare('DELETE FROM customer_memberships WHERE user_id = ?').run('user-1');

            const result = fixture.service.execute(fixture.command());

            expect(result).toEqual({
                status: 'denied',
                reasonCode: 'no-eligible-customer',
                auditPersisted: true,
            });
            expect(readContexts(fixture.connection)).toEqual([]);
            expect(readAuditEvents(fixture.connection)).toEqual([
                expect.objectContaining({
                    action: 'authentication.customer_selection.login_denied',
                    reason_code: 'no-eligible-customer',
                    actor_kind: 'user',
                    actor_id: 'user-1',
                    subject_id: 'user-1',
                    customer_id: null,
                }),
            ]);
            expect(readOutboxPayloads(fixture.connection)).toHaveLength(1);
        });
    });

    it.each([
        { name: 'suspended User', update: "UPDATE users SET status = 'suspended' WHERE user_id = 'user-1'", reason: 'user-unavailable' },
        { name: 'changed security epoch', update: 'UPDATE users SET security_epoch = 1 WHERE user_id = \'user-1\'', reason: 'security-epoch-changed' },
        {
            name: 'changed external identity mapping',
            update: "UPDATE external_identities SET subject = 'opaque-subject-replaced' WHERE user_id = 'user-1'",
            reason: 'user-unavailable',
        },
    ] as const)('audits a $name detected after OIDC resolution without creating a context', ({ update, reason }) => {
        withContextFixture(fixture => {
            fixture.connection.exec(update);

            expect(fixture.service.execute(fixture.command())).toEqual({
                status: 'denied',
                reasonCode: reason,
                auditPersisted: true,
            });
            expect(readContexts(fixture.connection)).toEqual([]);
            expect(readAuditEvents(fixture.connection)).toEqual([
                expect.objectContaining({
                    action: 'authentication.customer_selection.context_creation_denied',
                    reason_code: reason,
                    actor_kind: 'user',
                    actor_id: 'user-1',
                    subject_id: null,
                    customer_id: null,
                }),
            ]);
        });
    });

    it('audits malformed verified login data as an invalid command and persists no context', () => {
        withContextFixture(fixture => {
            const malformedLogin = {
                ...fixture.login,
                verifiedAuthenticationEvidence: {
                    ...fixture.login.verifiedAuthenticationEvidence,
                    proof: { ...fixture.login.verifiedAuthenticationEvidence.proof, uv: false as never },
                },
            } as CompletedKeycloakHumanLogin;

            expect(fixture.service.execute(fixture.command(malformedLogin))).toEqual({
                status: 'denied',
                reasonCode: 'invalid-command',
                auditPersisted: true,
            });
            expect(readContexts(fixture.connection)).toEqual([]);
            expect(readAuditEvents(fixture.connection)).toEqual([
                expect.objectContaining({
                    action: 'authentication.customer_selection.context_creation_denied',
                    reason_code: 'invalid-command',
                    actor_kind: 'user',
                    actor_id: 'user-1',
                }),
            ]);
        });
    });

    it('rolls back context creation when the required success audit cannot be written', () => {
        withContextFixture(fixture => {
            fixture.connection.exec(`
                CREATE TRIGGER reject_selection_creation_audit
                BEFORE INSERT ON audit_events
                BEGIN
                    SELECT RAISE(FAIL, 'audit store unavailable');
                END;
            `);

            expect(() => fixture.service.execute(fixture.command())).toThrow('audit store unavailable');
            expect(readContexts(fixture.connection)).toEqual([]);
            expect(readAuditEvents(fixture.connection)).toEqual([]);
            expect(readOutboxPayloads(fixture.connection)).toEqual([]);
        });
    });

    it('keeps the generic no-eligible-customer denial if durable denial audit is unavailable', () => {
        withContextFixture(fixture => {
            fixture.connection.prepare('DELETE FROM customer_memberships WHERE user_id = ?').run('user-1');
            fixture.connection.exec(`
                CREATE TRIGGER reject_selection_denial_audit
                BEFORE INSERT ON audit_events
                BEGIN
                    SELECT RAISE(FAIL, 'audit store unavailable');
                END;
            `);

            expect(fixture.service.execute(fixture.command())).toEqual({
                status: 'denied',
                reasonCode: 'no-eligible-customer',
                auditPersisted: false,
            });
            expect(readContexts(fixture.connection)).toEqual([]);
        });
    });

    it('rejects a ticket lifetime outside the approved one-second-to-five-minute bound', () => {
        withContextFixture(fixture => {
            expect(
                () =>
                    new CreateCustomerSelectionContextService(
                        fixture.runtime,
                        fixture.credentials,
                        new NodeUuidV7Adapter(),
                        { now: () => parseUnixTimestampSeconds(NOW_SECONDS) },
                        new CatalogCustomerSelectionAuditEventFactoryAdapter(new NodeUuidV7Adapter()),
                        0,
                        CLOCK_UNCERTAINTY_MS
                    )
            ).toThrow('Customer-selection ticket lifetime is invalid.');
        });
    });
});

interface ContextFixture {
    readonly connection: Database.Database;
    readonly runtime: SqliteApplicationRuntime;
    readonly credentials: NodeSelectionCredentialAdapter;
    readonly service: CreateCustomerSelectionContextService;
    readonly login: CompletedKeycloakHumanLogin;
    setNowSeconds(value: number): void;
    command(login?: CompletedKeycloakHumanLogin): Parameters<CreateCustomerSelectionContextService['execute']>[0];
}

const withContextFixture = (run: (fixture: ContextFixture) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-selection-create-'));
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
            const time = { nowSeconds: NOW_SECONDS };
            const clock = { now: () => parseUnixTimestampSeconds(time.nowSeconds) };
            const login: CompletedKeycloakHumanLogin = Object.freeze({
                connectionId: CONNECTION_ID,
                userId: 'user-1',
                userSecurityEpoch: 0,
                verifiedAuthenticationEvidence: Object.freeze({
                    issuer: ISSUER,
                    subject: SUBJECT,
                    proof: Object.freeze({
                        version: 1,
                        method: 'webauthn',
                        uv: true,
                        authenticated_at_ms: 99_000,
                    }),
                    timestampPrecisionMs: 1_000,
                }),
            });
            const service = new CreateCustomerSelectionContextService(
                runtime,
                credentials,
                new NodeUuidV7Adapter(),
                clock,
                new CatalogCustomerSelectionAuditEventFactoryAdapter(new NodeUuidV7Adapter()),
                TICKET_LIFETIME_MS,
                CLOCK_UNCERTAINTY_MS
            );

            run({
                connection,
                runtime,
                credentials,
                service,
                login,
                setNowSeconds: (value: number) => {
                    time.nowSeconds = value;
                },
                command: (selectedLogin = login) => ({
                    login: selectedLogin,
                    auditContext: { origin: 'internal' },
                }),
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
        .run(ISSUER, SUBJECT, 'user-1', 1);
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

const readContexts = (connection: Database.Database) =>
    connection
        .prepare(
            'SELECT ticket_digest, browser_binding_digest, context_id, user_id, issuer, subject, connection_id, user_security_epoch, proof_version, proof_method, proof_user_verified, authenticated_at_ms, timestamp_precision_ms, created_at_ms, expires_at_ms, status FROM customer_selection_contexts ORDER BY created_at_ms'
        )
        .all() as readonly {
        readonly ticket_digest: string;
        readonly browser_binding_digest: string;
        readonly context_id: string;
        readonly user_id: string;
        readonly issuer: string;
        readonly subject: string;
        readonly connection_id: string;
        readonly user_security_epoch: number;
        readonly proof_version: number;
        readonly proof_method: string;
        readonly proof_user_verified: number;
        readonly authenticated_at_ms: number;
        readonly timestamp_precision_ms: number;
        readonly created_at_ms: number;
        readonly expires_at_ms: number;
        readonly status: string;
    }[];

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
    connection.prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, event_id').all() as readonly {
        readonly payload_json: string;
    }[];
