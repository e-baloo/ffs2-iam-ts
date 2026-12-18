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
import { IAM_SQLITE_MIGRATIONS } from './SqliteMigrations';
import { SqliteApplicationRuntime } from './SqliteApplicationRuntime';
import { SqliteMigrationRunner } from './SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from './SqliteUnitOfWorkAdapter';
import { parseUuidV7 } from '../../../types/UuidV7';

describe('SQLite application runtime and core schema', () => {
    it('reports readability for readiness: true while open, false once the connection is closed', () => {
        const directory = mkdtempSync(join(tmpdir(), 'iam-runtime-readiness-'));

        try {
            const runtime = new SqliteApplicationRuntime(join(directory, 'iam.sqlite'));

            expect(runtime.isReadable()).toBe(true);
            runtime.onApplicationShutdown();
            expect(runtime.isReadable()).toBe(false);
        } finally {
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('applies the core schema on startup and validates its migration history on reopen', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-runtime-schema-'));
        const filename = join(directory, 'iam.sqlite');
        const firstRuntime = new SqliteApplicationRuntime(filename);
        firstRuntime.onApplicationShutdown();

        const unitOfWork = new SqliteUnitOfWorkAdapter(filename, () => undefined);

        try {
            expect(
                new SqliteMigrationRunner(
                    unitOfWork.connectionForInfrastructure,
                    IAM_SQLITE_MIGRATIONS
                ).migrate()
            ).toEqual([]);

            expect(
                unitOfWork.connectionForInfrastructure
                    .prepare("SELECT name FROM sqlite_schema WHERE type = 'trigger' AND name NOT LIKE 'sqlite_%'")
                    .all()
            ).toEqual([]);

            const tables = unitOfWork.connectionForInfrastructure
                .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
                .all()
                .map(row => (row as { readonly name: string }).name);

            expect(tables).toContain('users');
            expect(tables).toContain('external_identities');
            expect(tables).toContain('customer_refs');
            expect(tables).toContain('tenant_refs');
            expect(tables).toContain('customer_memberships');
            expect(tables).toContain('tenant_memberships');
            expect(tables).toContain('service_principals');
            expect(tables).toContain('machine_client_bindings');
            expect(tables).toContain('permission_catalogs');
            expect(tables).toContain('permission_catalog_entries');
            expect(tables).toContain('customer_permission_catalog_approvals');
            expect(tables).toContain('customer_permission_scope_approvals');
            expect(tables).toContain('sessions');
            expect(tables).toContain('session_authentication_evidence');

            expect(
                unitOfWork.connectionForInfrastructure
                    .prepare('PRAGMA table_info(audit_events)')
                    .all()
                    .map(row => (row as { readonly name: string }).name)
            ).toContain('coordination_id');
        } finally {
            unitOfWork.close();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('enforces machine foreign keys and unique provider client identities', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-machine-schema-'));
        const filename = join(directory, 'iam.sqlite');
        const unitOfWork = new SqliteUnitOfWorkAdapter(filename, () => undefined);

        try {
            new SqliteMigrationRunner(
                unitOfWork.connectionForInfrastructure,
                IAM_SQLITE_MIGRATIONS
            ).migrate();

            const connection = unitOfWork.connectionForInfrastructure;
            connection.prepare(`
                INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
                VALUES (?, ?, 'active', 1, 1)
            `).run('1000000001', 'Customer Alpha');

            expect(() =>
                connection.prepare(`
                    INSERT INTO service_principals (
                        service_principal_id, customer_id, is_active, created_at_ms, updated_at_ms
                    ) VALUES (?, ?, 1, 1, 1)
                `).run('machine-principal-unlinked', '1000000002')
            ).toThrow();

            connection.prepare(`
                INSERT INTO service_principals (
                    service_principal_id, customer_id, is_active, created_at_ms, updated_at_ms
                ) VALUES (?, ?, 1, 1, 1)
            `).run('machine-principal-1', '1000000001');
            const insertBinding = connection.prepare(`
                INSERT INTO machine_client_bindings (
                    binding_id, service_principal_id, issuer, client_identifier, created_at_ms
                ) VALUES (?, ?, ?, ?, ?)
            `);

            insertBinding.run('binding-1', 'machine-principal-1', 'https://issuer.example/realm', 'importer-v1', 10);
            expect(() =>
                insertBinding.run('binding-duplicate', 'machine-principal-1', 'https://issuer.example/realm', 'importer-v1', 13)
            ).toThrow();
        } finally {
            unitOfWork.close();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('adds machine identity, audit metadata, and empty scope-policy tables without changing existing IAM records', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-machine-upgrade-'));
        const filename = join(directory, 'iam.sqlite');
        const unitOfWork = new SqliteUnitOfWorkAdapter(filename, () => undefined);

        try {
            const connection = unitOfWork.connectionForInfrastructure;
            const previousMigrations = IAM_SQLITE_MIGRATIONS.filter(migration => migration.version <= 13);
            new SqliteMigrationRunner(connection, previousMigrations).migrate();
            connection.prepare(`
                INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
                VALUES ('1000000001', 'Customer Alpha', 'active', 3, 10)
            `).run();

            const migrations = new SqliteMigrationRunner(connection, IAM_SQLITE_MIGRATIONS);
            expect(migrations.migrate()).toEqual([14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]);
            expect(
                connection.prepare('SELECT customer_id, label, source_revision FROM customer_refs').get()
            ).toEqual({ customer_id: '1000000001', label: 'Customer Alpha', source_revision: 3 });
            expect(
                connection.prepare('SELECT count(*) AS count FROM service_principals').get()
            ).toEqual({ count: 0 });
            expect(
                connection.prepare('SELECT count(*) AS count FROM machine_client_bindings').get()
            ).toEqual({ count: 0 });
            expect(
                connection.prepare('SELECT count(*) AS count FROM permission_catalogs').get()
            ).toEqual({ count: 0 });
            expect(
                connection.prepare('SELECT count(*) AS count FROM customer_permission_scope_approvals').get()
            ).toEqual({ count: 0 });
            expect(
                (connection.prepare('PRAGMA table_info(audit_events)').all() as readonly { name: string }[]).map(
                    column => column.name
                )
            ).toContain('machine_principal_id');
            expect(
                (connection.prepare('PRAGMA table_info(audit_events)').all() as readonly { name: string }[]).map(
                    column => column.name
                )
            ).toContain('catalog_manifest_sha256');
            expect(
                connection.prepare("SELECT name FROM sqlite_schema WHERE type = 'trigger' AND name NOT LIKE 'sqlite_%'")
                    .all()
            ).toEqual([]);
        } finally {
            unitOfWork.close();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('adds operator provenance to populated catalog policy on a version-17 database', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-catalog-provenance-upgrade-'));
        const filename = join(directory, 'iam.sqlite');
        const unitOfWork = new SqliteUnitOfWorkAdapter(filename, () => undefined);

        try {
            const connection = unitOfWork.connectionForInfrastructure;
            const previousMigrations = IAM_SQLITE_MIGRATIONS.filter(migration => migration.version <= 17);
            new SqliteMigrationRunner(connection, previousMigrations).migrate();
            connection.exec(`
                INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
                VALUES ('1000000001', 'Customer Alpha', 'active', 3, 10);
                INSERT INTO permission_catalogs (
                    catalog_namespace, resource_identifier, catalog_version, manifest_sha256, imported_at_ms
                ) VALUES (
                    'orders', 'https://api.example.test/orders', 4,
                    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 20
                );
                INSERT INTO permission_catalog_entries (catalog_namespace, permission_id)
                VALUES ('orders', 'orders:order.read');
                INSERT INTO customer_permission_catalog_approvals (
                    customer_id, catalog_namespace, approved_at_ms
                ) VALUES ('1000000001', 'orders', 30);
                INSERT INTO customer_permission_scope_approvals (
                    customer_id, catalog_namespace, permission_id, approved_at_ms
                ) VALUES ('1000000001', 'orders', 'orders:order.read', 30);
            `);

            expect(new SqliteMigrationRunner(connection, IAM_SQLITE_MIGRATIONS).migrate()).toEqual([18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]);
            expect(
                connection.prepare(`
                    SELECT catalog_version, manifest_sha256, imported_by_operator_user_id
                    FROM permission_catalogs WHERE catalog_namespace = 'orders'
                `).get()
            ).toEqual({
                catalog_version: 4,
                manifest_sha256: 'a'.repeat(64),
                imported_by_operator_user_id: null,
            });
            expect(
                connection.prepare(`
                    SELECT approved_at_ms, approved_by_operator_user_id
                    FROM customer_permission_catalog_approvals
                    WHERE customer_id = '1000000001' AND catalog_namespace = 'orders'
                `).get()
            ).toEqual({ approved_at_ms: 30, approved_by_operator_user_id: null });
            expect(
                connection.prepare('SELECT permission_id FROM customer_permission_scope_approvals').get()
            ).toEqual({ permission_id: 'orders:order.read' });
            expect(
                connection.prepare("SELECT name FROM sqlite_schema WHERE type = 'trigger' AND name NOT LIKE 'sqlite_%'").all()
            ).toEqual([]);
        } finally {
            unitOfWork.close();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('upgrades a version-2 database with existing identity and membership data through current schema versions', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-runtime-session-upgrade-'));
        const filename = join(directory, 'iam.sqlite');
        const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

        try {
            const previousMigrations = IAM_SQLITE_MIGRATIONS.filter(migration => migration.version <= 2);
            new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, previousMigrations).migrate();
            bootstrap.connectionForInfrastructure.exec(`
                INSERT INTO users (user_id, status, created_at_ms, updated_at_ms)
                VALUES ('legacy-user', 'active', 1, 1);
                INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
                VALUES ('1000000001', 'Customer Alpha', 'active', 1, 1);
                INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms)
                VALUES ('legacy-user', '1000000001', 'active', 1, 1);
            `);
        } finally {
            bootstrap.close();
        }

        const runtime = new SqliteApplicationRuntime(filename);

        try {
            expect(
                runtime.runInTransaction(transaction => transaction.identities.findUserStatus('legacy-user'))
            ).toBe('active');
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.sessions.createCustomerSession({
                        sessionId: 'legacy-upgraded-session',
                        userId: 'legacy-user',
                        customerId: '1000000001',
                        createdAtMs: 1_000,
                        idleTimeoutMs: 500,
                        absoluteExpiresAtMs: 2_000,
                        authenticationConnectionId: null,
                        authenticationEvidence: null,
                    })
                )
            ).toBe(true);
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.sessions.findCustomerSession('legacy-upgraded-session')?.userId
                )
            ).toBe('legacy-user');
        } finally {
            runtime.onApplicationShutdown();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('adds optional authentication evidence without changing existing session rows', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-runtime-proof-upgrade-'));
        const filename = join(directory, 'iam.sqlite');
        const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

        try {
            const previousMigrations = IAM_SQLITE_MIGRATIONS.filter(migration => migration.version <= 5);
            new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, previousMigrations).migrate();
            bootstrap.connectionForInfrastructure.exec(`
                INSERT INTO users (user_id, status, created_at_ms, updated_at_ms)
                VALUES ('legacy-session-user', 'active', 1, 1);
                INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
                VALUES ('1000000001', 'Customer Alpha', 'active', 1, 1);
                INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms)
                VALUES ('legacy-session-user', '1000000001', 'active', 1, 1);
                INSERT INTO sessions (
                    session_id, user_id, customer_id, user_security_epoch,
                    created_at_ms, last_activity_at_ms, idle_timeout_ms,
                    idle_expires_at_ms, absolute_expires_at_ms
                ) VALUES (
                    'legacy-session', 'legacy-session-user', '1000000001', 0,
                    1000, 1000, 500, 1500, 3000
                );
            `);
        } finally {
            bootstrap.close();
        }

        const runtime = new SqliteApplicationRuntime(filename);

        try {
            expect(
                runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession('legacy-session'))
            ).toMatchObject({
                userId: 'legacy-session-user',
                authenticationConnectionId: null,
                authenticationEvidence: null,
            });
        } finally {
            runtime.onApplicationShutdown();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('adds coordination IDs to an existing v3 audit table without rewriting old audit evidence', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-runtime-audit-upgrade-'));
        const filename = join(directory, 'iam.sqlite');
        const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

        try {
            const previousMigrations = IAM_SQLITE_MIGRATIONS.filter(migration => migration.version <= 3);
            new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, previousMigrations).migrate();
            bootstrap.connectionForInfrastructure
                .prepare(`
                    INSERT INTO audit_events (
                        event_id, schema_version, occurred_at_ms, action, reason_code, origin
                    ) VALUES (?, ?, ?, ?, ?, ?)
                `)
                .run('legacy-event', 1, 1_000, 'user.identity.provisioned', 'completed', 'internal');
        } finally {
            bootstrap.close();
        }

        const runtime = new SqliteApplicationRuntime(filename);

        try {
            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT event_id, action, coordination_id, platform_scope FROM audit_events WHERE event_id = ?')
                        .get('legacy-event')
                ).toEqual({
                    event_id: 'legacy-event',
                    action: 'user.identity.provisioned',
                    coordination_id: null,
                    platform_scope: 0,
                });
            } finally {
                reader.close();
            }
        } finally {
            runtime.onApplicationShutdown();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('enforces user identity uniqueness and same-customer membership/projection relationships', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-core-constraints-'));
        const filename = join(directory, 'iam.sqlite');
        const unitOfWork = new SqliteUnitOfWorkAdapter(filename, () => undefined);

        try {
            new SqliteMigrationRunner(
                unitOfWork.connectionForInfrastructure,
                IAM_SQLITE_MIGRATIONS
            ).migrate();

            const connection = unitOfWork.connectionForInfrastructure;

            connection
                .prepare(
                    'INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?)'
                )
                .run('user-1', 'active', 1, 1);
            connection
                .prepare(
                    'INSERT INTO external_identities (issuer, subject, user_id, created_at_ms) VALUES (?, ?, ?, ?)'
                )
                .run('https://idp.example', 'sub-1', 'user-1', 1);
            connection
                .prepare(
                    'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
                )
                .run('1000000001', 'Customer Alpha', 'active', 1, 1);
            connection
                .prepare(
                    'INSERT INTO tenant_refs (customer_id, tenant_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?)'
                )
                .run('1000000001', 'paris', 'Paris', 'active', 1, 1);
            connection
                .prepare(
                    'INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
                )
                .run('user-1', '1000000001', 'active', 1, 1);
            connection
                .prepare(
                    'INSERT INTO tenant_memberships (user_id, customer_id, tenant_id, created_at_ms) VALUES (?, ?, ?, ?)'
                )
                .run('user-1', '1000000001', 'paris', 1);

            expect(() =>
                connection
                    .prepare(
                        'INSERT INTO external_identities (issuer, subject, user_id, created_at_ms) VALUES (?, ?, ?, ?)'
                    )
                    .run('https://idp.example', 'sub-2', 'user-1', 2)
            ).toThrow();
            expect(() =>
                connection
                    .prepare(
                        'INSERT INTO tenant_memberships (user_id, customer_id, tenant_id, created_at_ms) VALUES (?, ?, ?, ?)'
                    )
                    .run('user-1', '1000000002', 'paris', 1)
            ).toThrow();
        } finally {
            unitOfWork.close();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('refuses startup when the stored migration checksum no longer matches the bundled schema', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-runtime-checksum-'));
        const filename = join(directory, 'iam.sqlite');
        const unitOfWork = new SqliteUnitOfWorkAdapter(filename, () => undefined);

        try {
            new SqliteMigrationRunner(
                unitOfWork.connectionForInfrastructure,
                IAM_SQLITE_MIGRATIONS
            ).migrate();
            unitOfWork.connectionForInfrastructure
                .prepare('UPDATE iam_schema_migrations SET checksum = ? WHERE version = 1')
                .run('0'.repeat(64));
        } finally {
            unitOfWork.close();
        }

        try {
            expect(() => new SqliteApplicationRuntime(filename)).toThrow(/checksum-mismatch/);
        } finally {
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('commits audit and outbox together and rolls both back with a failed command', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-audit-atomicity-'));
        const filename = join(directory, 'iam.sqlite');
        const runtime = new SqliteApplicationRuntime(filename);
        const event = {
            eventId: 'event-create-membership-1',
            schemaVersion: 1,
            occurredAtMs: 1_000,
            action: 'membership.customer.created',
            reasonCode: 'completed',
            origin: 'http',
            actor: { kind: 'user' as const, id: 'operator-1' },
            subject: { type: 'customer-membership', id: 'user-1:1000000001' },
            scope: { customerId: '1000000001' },
            correlationId: 'request-1',
            coordinationId: parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ab'),
        };

        try {
            expect(() =>
                runtime.runInTransaction(transaction => {
                    transaction.auditOutbox.append(event);
                    throw new Error('business write failed');
                })
            ).toThrow('business write failed');

            runtime.runInTransaction(transaction => transaction.auditOutbox.append(event));

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                const counts = reader.connectionForInfrastructure
                    .prepare(`
                        SELECT
                            (SELECT count(*) FROM audit_events) AS audit_count,
                            (SELECT count(*) FROM outbox_events) AS outbox_count
                    `)
                    .get() as { readonly audit_count: number; readonly outbox_count: number };
                const payload = reader.connectionForInfrastructure
                    .prepare('SELECT payload_json FROM outbox_events WHERE event_id = ?')
                    .get(event.eventId) as { readonly payload_json: string };
                const audit = reader.connectionForInfrastructure
                    .prepare('SELECT coordination_id FROM audit_events WHERE event_id = ?')
                    .get(event.eventId);

                expect(counts).toEqual({ audit_count: 1, outbox_count: 1 });
                expect(JSON.parse(payload.payload_json)).toEqual(event);
                expect(audit).toEqual({ coordination_id: event.coordinationId });
                expect(payload.payload_json).not.toContain('access_token');
                expect(runtime.auditWriteMetrics.snapshot()).toMatchObject({
                    writesSucceeded: 1,
                    writesFailed: 1,
                    consecutiveFailures: 0,
                    degraded: false,
                    latencyCount: 2,
                });
            } finally {
                reader.close();
            }
        } finally {
            runtime.onApplicationShutdown();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('persists catalog revision metadata in retained audit rows and outbox payloads', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-catalog-audit-'));
        const filename = join(directory, 'iam.sqlite');
        const runtime = new SqliteApplicationRuntime(filename);
        const event = {
            eventId: 'event-catalog-imported-1',
            schemaVersion: 1,
            occurredAtMs: 2_000,
            action: 'authorization.catalog.imported',
            reasonCode: 'completed',
            origin: 'internal',
            actor: { kind: 'platform-operator' as const, id: 'operator-1' },
            subject: { type: 'permission-catalog', id: 'orders' },
            scope: { kind: 'platform' as const },
            catalogRevision: { catalogVersion: 4, manifestSha256: 'a'.repeat(64) },
        };

        try {
            runtime.runInTransaction(transaction => transaction.auditOutbox.append(event));

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure.prepare(`
                        SELECT catalog_version, catalog_manifest_sha256
                        FROM audit_events WHERE event_id = ?
                    `).get(event.eventId)
                ).toEqual({ catalog_version: 4, catalog_manifest_sha256: 'a'.repeat(64) });

                const payload = reader.connectionForInfrastructure.prepare(`
                    SELECT payload_json FROM outbox_events WHERE event_id = ?
                `).get(event.eventId) as { readonly payload_json: string };
                expect(JSON.parse(payload.payload_json)).toEqual(event);
            } finally {
                reader.close();
            }
        } finally {
            runtime.onApplicationShutdown();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('rejects malformed audit events before writing either record', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-audit-validation-'));
        const filename = join(directory, 'iam.sqlite');
        const runtime = new SqliteApplicationRuntime(filename);

        try {
            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.auditOutbox.append({
                        eventId: 'event-invalid-catalog-entry',
                        schemaVersion: 1,
                        occurredAtMs: 1,
                        action: 'membership.customer.created',
                        reasonCode: 'user-id-already-exists',
                        origin: 'internal',
                    })
                )
            ).toThrow('Audit event is invalid.');

            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.auditOutbox.append({
                        eventId: 'event-revision-on-wrong-action',
                        schemaVersion: 1,
                        occurredAtMs: 1,
                        action: 'membership.customer.created',
                        reasonCode: 'completed',
                        origin: 'internal',
                        catalogRevision: { catalogVersion: 1, manifestSha256: 'a'.repeat(64) },
                    })
                )
            ).toThrow('Audit event is invalid.');

            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.auditOutbox.append({
                        eventId: 'event-malformed-machine-principal-link',
                        schemaVersion: 1,
                        occurredAtMs: 1,
                        action: 'machine.binding.created',
                        reasonCode: 'completed',
                        origin: 'internal',
                        subject: {
                            type: 'machine-binding',
                            id: '018f47a2-7b3c-7def-8abc-1234567890af',
                        },
                        scope: { customerId: '1000000001' },
                        machinePrincipalId: 'not-a-service-principal-id',
                    })
                )
            ).toThrow('Audit event is invalid.');

            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.auditOutbox.append({
                        eventId: 'event-missing-machine-principal-link',
                        schemaVersion: 1,
                        occurredAtMs: 1,
                        action: 'machine.binding.created',
                        reasonCode: 'completed',
                        origin: 'internal',
                        subject: {
                            type: 'machine-binding',
                            id: '018f47a2-7b3c-7def-8abc-1234567890af',
                        },
                        scope: { customerId: '1000000001' },
                    })
                )
            ).toThrow('Audit event is invalid.');

            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.auditOutbox.append({
                        eventId: 'event-machine-field-on-human-event',
                        schemaVersion: 1,
                        occurredAtMs: 1,
                        action: 'membership.customer.created',
                        reasonCode: 'completed',
                        origin: 'internal',
                        machinePrincipalId: 'principal-1',
                    })
                )
            ).toThrow('Audit event is invalid.');

            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.auditOutbox.append({
                        eventId: '',
                        schemaVersion: 1,
                        occurredAtMs: 1,
                        action: 'membership.customer.created',
                        reasonCode: 'completed',
                        origin: 'http',
                    })
                )
            ).toThrow('Audit event is invalid.');

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT count(*) AS count FROM audit_events')
                        .get()
                ).toEqual({ count: 0 });
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT count(*) AS count FROM outbox_events')
                        .get()
                ).toEqual({ count: 0 });
            } finally {
                reader.close();
            }
        } finally {
            runtime.onApplicationShutdown();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('tracks committed audit transactions and exposes the current consecutive-failure state', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-audit-write-metrics-'));
        const filename = join(directory, 'iam.sqlite');
        const runtime = new SqliteApplicationRuntime(filename);
        const event = {
            eventId: 'event-metrics-1',
            schemaVersion: 1,
            occurredAtMs: 1_000,
            action: 'user.identity.provisioned',
            reasonCode: 'completed',
            origin: 'internal',
        };

        try {
            expect(() =>
                runtime.runInTransaction(transaction => {
                    transaction.auditOutbox.append(event);
                    throw new Error('command rolled back');
                })
            ).toThrow('command rolled back');
            expect(runtime.auditWriteMetrics.snapshot()).toMatchObject({
                writesSucceeded: 0,
                writesFailed: 1,
                consecutiveFailures: 1,
                degraded: true,
                latencyCount: 1,
            });

            runtime.runInTransaction(transaction =>
                transaction.auditOutbox.append({ ...event, eventId: 'event-metrics-2' })
            );

            expect(runtime.auditWriteMetrics.snapshot()).toMatchObject({
                writesSucceeded: 1,
                writesFailed: 1,
                consecutiveFailures: 0,
                degraded: false,
                latencyCount: 2,
            });
        } finally {
            runtime.onApplicationShutdown();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('rejects a malformed coordination ID before writing either record', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-audit-coordination-validation-'));
        const filename = join(directory, 'iam.sqlite');
        const runtime = new SqliteApplicationRuntime(filename);

        try {
            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.auditOutbox.append({
                        eventId: 'event-invalid-coordination',
                        schemaVersion: 1,
                        occurredAtMs: 1,
                        action: 'membership.customer.created',
                        reasonCode: 'completed',
                        origin: 'internal',
                        coordinationId: 'not-a-uuid-v7' as never,
                    })
                )
            ).toThrow('Audit event is invalid.');

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM audit_events').get()
                ).toEqual({ count: 0 });
                expect(
                    reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM outbox_events').get()
                ).toEqual({ count: 0 });
            } finally {
                reader.close();
            }
        } finally {
            runtime.onApplicationShutdown();
            rmSync(directory, { recursive: true, force: true });
        }
    });
});
