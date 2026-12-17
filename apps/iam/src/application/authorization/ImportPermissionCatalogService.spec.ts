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

import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { CatalogPermissionCatalogAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogPermissionCatalogAuditEventFactoryAdapter';
import { NodePermissionCatalogManifestDigestAdapter } from '../../adapters/outbound/crypto/NodePermissionCatalogManifestDigestAdapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import type { AuthenticatedCustomerPrincipal } from '../authentication/AuthenticateCustomerAccessTokenService';
import { PreparePermissionCatalogImportService } from '../permissions/PreparePermissionCatalogImportService';
import type { ClockPort } from '../ports/ClockPort';
import type { CustomerSessionAuthenticationEvidence } from '../ports/SessionRepositoryPort';
import { parseUnixTimestampSeconds } from '../../domain/durations/Duration';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import { ImportPermissionCatalogService } from './ImportPermissionCatalogService';
import type { ImportPermissionCatalogCommand } from './ImportPermissionCatalogService';

const CUSTOMER_ID = parseCustomerId('1000000001');
const IMPORTER_USER_ID = 'operator-importer';
const IMPORTER_SESSION_ID = '018f47a2-7b3c-7def-8abc-1234567890a1';
const NON_OPERATOR_USER_ID = 'plain-user';
const NON_OPERATOR_SESSION_ID = '018f47a2-7b3c-7def-8abc-1234567890a2';
const RESOURCE = 'https://api.example.test/orders';
const NOW_MS = 1_000_000;
const EVIDENCE: CustomerSessionAuthenticationEvidence = Object.freeze({
    proof: Object.freeze({ version: 1, method: 'webauthn', uv: true, authenticated_at_ms: 900_000 }),
    timestampPrecisionMs: 1_000,
});

describe('ImportPermissionCatalogService', () => {
    it('creates a catalog with operator provenance and a single import audit event', () => {
        withFixture(fixture => {
            const result = fixture.service.execute(command(manifest(1, ['orders:order.write', 'orders:order.read'])));

            expect(result).toEqual({
                status: 'completed',
                value: {
                    catalogNamespace: 'orders',
                    revision: revisionOf(manifest(1, ['orders:order.read', 'orders:order.write'])),
                    change: 'created',
                    addedPermissionIds: ['orders:order.read', 'orders:order.write'],
                    removedPermissionIds: [],
                },
            });
            expect(readCatalog(fixture)).toEqual({
                catalogNamespace: 'orders',
                resourceIdentifier: RESOURCE,
                revision: revisionOf(manifest(1, ['orders:order.read', 'orders:order.write'])),
                permissionIds: ['orders:order.read', 'orders:order.write'],
                importedByOperatorUserId: IMPORTER_USER_ID,
            });
            expect(readAudit(fixture.writer)).toEqual([
                expect.objectContaining({
                    action: 'authorization.catalog.imported',
                    reasonCode: 'completed',
                    actor: { kind: 'platform-operator', id: IMPORTER_USER_ID },
                    subject: { type: 'permission-catalog', id: 'orders' },
                    scope: { kind: 'platform' },
                    catalogRevision: revisionOf(manifest(1, ['orders:order.read', 'orders:order.write'])),
                }),
            ]);
            expect(JSON.stringify(readAudit(fixture.writer))).not.toContain('orders:order.read');
        });
    });

    it('treats an exact retry of the current revision as an unaudited no-op', () => {
        withFixture(fixture => {
            fixture.service.execute(command(manifest(1, ['orders:order.read'])));

            expect(fixture.service.execute(command(manifest(1, ['orders:order.read'])))).toMatchObject({
                status: 'completed',
                value: { change: 'unchanged', addedPermissionIds: [], removedPermissionIds: [] },
            });
            expect(readAudit(fixture.writer)).toHaveLength(1);
        });
    });

    it('advances to a higher version, adding and removing unreferenced PermissionIds', () => {
        withFixture(fixture => {
            fixture.service.execute(command(manifest(1, ['orders:order.read', 'orders:order.write'])));

            expect(
                fixture.service.execute(command(manifest(2, ['orders:order.read', 'orders:order.refund'])))
            ).toMatchObject({
                status: 'completed',
                value: {
                    change: 'advanced',
                    addedPermissionIds: ['orders:order.refund'],
                    removedPermissionIds: ['orders:order.write'],
                },
            });
            expect(readCatalog(fixture)?.permissionIds).toEqual(['orders:order.read', 'orders:order.refund']);
            expect(readCatalog(fixture)?.revision.catalogVersion).toBe(2);
            expect(readAudit(fixture.writer).map(event => event.action)).toEqual([
                'authorization.catalog.imported',
                'authorization.catalog.imported',
            ]);
        });
    });

    it('rejects the whole revision when it removes a customer-approved PermissionId', () => {
        withFixture(fixture => {
            fixture.service.execute(command(manifest(1, ['orders:order.read', 'orders:order.write'])));
            approveForCustomer(fixture.writer, ['orders:order.write']);

            const result = fixture.service.execute(command(manifest(2, ['orders:order.read', 'orders:order.refund'])));

            expect(result).toEqual({ status: 'denied', reasonCode: 'invalid-command', auditPersisted: true });
            expect(readCatalog(fixture)?.revision.catalogVersion).toBe(1);
            expect(readCatalog(fixture)?.permissionIds).toEqual(['orders:order.read', 'orders:order.write']);
            expect(readAudit(fixture.writer).at(-1)).toEqual(
                expect.objectContaining({
                    action: 'authorization.catalog.import_denied',
                    reasonCode: 'invalid-command',
                    subject: { type: 'permission-catalog', id: 'orders' },
                    catalogRevision: revisionOf(manifest(2, ['orders:order.read', 'orders:order.refund'])),
                })
            );
        });
    });

    it('rejects stale and conflicting revisions without changing the catalog', () => {
        withFixture(fixture => {
            fixture.service.execute(command(manifest(2, ['orders:order.read'])));

            expect(fixture.service.execute(command(manifest(1, ['orders:order.read'])))).toMatchObject({
                status: 'denied',
                reasonCode: 'revision-stale',
            });
            expect(fixture.service.execute(command(manifest(2, ['orders:order.write'])))).toMatchObject({
                status: 'denied',
                reasonCode: 'revision-stale',
            });
            expect(readCatalog(fixture)?.permissionIds).toEqual(['orders:order.read']);
        });
    });

    it('keeps a catalog bound to its resource and a resource bound to one namespace', () => {
        withFixture(fixture => {
            fixture.service.execute(command(manifest(1, ['orders:order.read'])));

            expect(
                fixture.service.execute(
                    command(manifest(2, ['orders:order.read'], { resourceIdentifier: 'https://api.example.test/other' }))
                )
            ).toMatchObject({ status: 'denied', reasonCode: 'invalid-command' });
            expect(
                fixture.service.execute(
                    command(manifest(1, ['billing:invoice.read'], { catalogNamespace: 'billing' }))
                )
            ).toMatchObject({ status: 'denied', reasonCode: 'invalid-command' });
            expect(readCatalog(fixture)?.resourceIdentifier).toBe(RESOURCE);
            expect(
                fixture.runtime.runInTransaction(transaction => transaction.permissionCatalogs.findCatalog('billing'))
            ).toBeUndefined();
        });
    });

    it('rejects invalid manifests, including the reserved IAM namespace, as schema-rejected', () => {
        withFixture(fixture => {
            for (const invalid of [
                { ...manifest(1, ['orders:order.read']), extra: true },
                manifest(1, ['billing:invoice.read']),
                manifest(1, ['bc-iam:role.assign'], { catalogNamespace: 'bc-iam' }),
            ]) {
                expect(fixture.service.execute(command(invalid))).toMatchObject({
                    status: 'denied',
                    reasonCode: 'schema-rejected',
                });
            }

            expect(readAudit(fixture.writer)).toEqual(
                Array.from({ length: 3 }, () =>
                    expect.objectContaining({
                        action: 'authorization.catalog.import_denied',
                        reasonCode: 'schema-rejected',
                        actor: { kind: 'platform-operator', id: IMPORTER_USER_ID },
                    })
                )
            );
            expect(readAudit(fixture.writer).some(event => 'subject' in event)).toBe(false);
            expect(readCatalog(fixture)).toBeUndefined();
        });
    });

    it('records the http origin only when the caller says so, on success and on denial', () => {
        withFixture(fixture => {
            const denied = fixture.service.execute({
                ...command({ not: 'a manifest' }, createPrincipal(NON_OPERATOR_USER_ID, NON_OPERATOR_SESSION_ID)),
                origin: 'http',
            });
            const completed = fixture.service.execute({ ...command(manifest(1, ['orders:order.read'])), origin: 'http' });
            const internal = fixture.service.execute({
                ...command(manifest(2, ['orders:order.read'])),
                origin: 'anything-else' as never,
            });

            expect([denied.status, completed.status, internal.status]).toEqual(['denied', 'completed', 'completed']);
            expect(readAudit(fixture.writer).map(event => event.origin)).toEqual(['http', 'http', 'internal']);
        });
    });

    it('rejects a non-operator before inspecting the manifest', () => {
        withFixture(fixture => {
            const result = fixture.service.execute(
                command({ not: 'a manifest' }, createPrincipal(NON_OPERATOR_USER_ID, NON_OPERATOR_SESSION_ID))
            );

            expect(result).toEqual({ status: 'denied', reasonCode: 'source-untrusted', auditPersisted: true });
            expect(readAudit(fixture.writer)).toEqual([
                expect.objectContaining({
                    action: 'authorization.catalog.import_denied',
                    reasonCode: 'source-untrusted',
                    actor: { kind: 'user', id: NON_OPERATOR_USER_ID },
                }),
            ]);
        });
    });

    it('rejects a malformed principal without attributing an actor', () => {
        withFixture(fixture => {
            const result = fixture.service.execute({
                manifest: manifest(1, ['orders:order.read']),
                authenticatedOperator: { userId: IMPORTER_USER_ID } as unknown as AuthenticatedCustomerPrincipal,
            });

            expect(result).toMatchObject({ status: 'denied', reasonCode: 'source-untrusted' });
            expect(readAudit(fixture.writer)[0]).not.toHaveProperty('actor');
            expect(readCatalog(fixture)).toBeUndefined();
        });
    });

    it('rejects a revoked operator binding and stale proof', () => {
        withFixture(fixture => {
            fixture.writer.connectionForInfrastructure.prepare(`
                UPDATE session_authentication_evidence SET authenticated_at_ms = 700000 WHERE session_id = ?
            `).run(IMPORTER_SESSION_ID);
            const staleProof = createPrincipal(IMPORTER_USER_ID, IMPORTER_SESSION_ID, {
                proof: Object.freeze({ ...EVIDENCE.proof, authenticated_at_ms: 700_000 }),
                timestampPrecisionMs: EVIDENCE.timestampPrecisionMs,
            });

            expect(fixture.service.execute(command(manifest(1, ['orders:order.read']), staleProof))).toMatchObject({
                status: 'denied',
                reasonCode: 'source-untrusted',
            });

            fixture.writer.connectionForInfrastructure.prepare(`
                UPDATE platform_operator_bindings SET status = 'revoked', revoked_at_ms = ? WHERE user_id = ?
            `).run(NOW_MS, IMPORTER_USER_ID);

            expect(fixture.service.execute(command(manifest(1, ['orders:order.read'])))).toMatchObject({
                status: 'denied',
                reasonCode: 'source-untrusted',
            });
            expect(readCatalog(fixture)).toBeUndefined();
        });
    });

    it('rechecks proof freshness immediately before the import effect', () => {
        let clockReads = 0;
        const advancingClock: ClockPort = {
            now: vi.fn(() =>
                parseUnixTimestampSeconds(clockReads++ === 0 ? NOW_MS / 1_000 : (NOW_MS + 300_000) / 1_000)
            ),
        };

        withFixture(fixture => {
            const service = createService(fixture.runtime, advancingClock);

            expect(service.execute(command(manifest(1, ['orders:order.read'])))).toMatchObject({
                status: 'denied',
                reasonCode: 'source-untrusted',
            });
            expect(readCatalog(fixture)).toBeUndefined();
            expect(readAudit(fixture.writer)).toEqual([
                expect.objectContaining({ subject: { type: 'permission-catalog', id: 'orders' } }),
            ]);
        });
    });

    it('rolls back the catalog when the success outbox append fails', () => {
        withFixture(fixture => {
            fixture.writer.connectionForInfrastructure.exec(`
                CREATE TRIGGER reject_test_outbox_insert
                BEFORE INSERT ON outbox_events
                BEGIN
                    SELECT RAISE(ABORT, 'test outbox unavailable');
                END;
            `);

            expect(() => fixture.service.execute(command(manifest(1, ['orders:order.read'])))).toThrow(
                'test outbox unavailable'
            );
            expect(readCatalog(fixture)).toBeUndefined();
            expect(
                fixture.writer.connectionForInfrastructure
                    .prepare('SELECT count(*) AS count FROM permission_catalog_entries')
                    .get()
            ).toEqual({ count: 0 });
        });
    });

    it('fails without writing when the manifest digest is unavailable', () => {
        withFixture(fixture => {
            const service = new ImportPermissionCatalogService(
                fixture.runtime,
                fixedClock(),
                auditFactory(),
                new PreparePermissionCatalogImportService({
                    sha256Hex: () => {
                        throw new Error('digest unavailable');
                    },
                }),
                0
            );

            expect(() => service.execute(command(manifest(1, ['orders:order.read'])))).toThrow(
                'temporarily unavailable'
            );
            expect(readCatalog(fixture)).toBeUndefined();
            expect(readAudit(fixture.writer)).toHaveLength(0);
        });
    });
});

type Fixture = Readonly<{
    runtime: SqliteApplicationRuntime;
    writer: SqliteUnitOfWorkAdapter<undefined>;
    service: ImportPermissionCatalogService;
}>;

const fixedClock = (): ClockPort => ({ now: vi.fn(() => parseUnixTimestampSeconds(NOW_MS / 1_000)) });

const auditFactory = () => {
    let next = 0;

    return new CatalogPermissionCatalogAuditEventFactoryAdapter({
        generate: vi.fn(() => parseUuidV7(`018f47a2-7b3c-7def-8abc-${(0x1234567890ab + next++).toString(16)}`)),
    });
};

const createService = (runtime: SqliteApplicationRuntime, clock: ClockPort = fixedClock()) =>
    new ImportPermissionCatalogService(
        runtime,
        clock,
        auditFactory(),
        new PreparePermissionCatalogImportService(new NodePermissionCatalogManifestDigestAdapter()),
        0
    );

const withFixture = (run: (fixture: Fixture) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-catalog-import-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const writer = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        seedOperators(writer);
        run({ runtime, writer, service: createService(runtime) });
    } finally {
        writer.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};

const seedOperators = (writer: SqliteUnitOfWorkAdapter<undefined>): void => {
    const connection = writer.connectionForInfrastructure;

    connection.prepare(`
        INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
        VALUES (?, 'Import test customer', 'active', 1, 1)
    `).run(CUSTOMER_ID);

    for (const [userId, sessionId, operator] of [
        [IMPORTER_USER_ID, IMPORTER_SESSION_ID, true],
        [NON_OPERATOR_USER_ID, NON_OPERATOR_SESSION_ID, false],
    ] as const) {
        connection.prepare(`
            INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms)
            VALUES (?, 'active', 0, 1, 1)
        `).run(userId);

        if (operator) {
            connection.prepare(`
                INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms)
                VALUES (?, 'active', 1, NULL)
            `).run(userId);
        }

        connection.prepare(`
            INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms)
            VALUES (?, ?, 'active', 1, 1)
        `).run(userId, CUSTOMER_ID);
        connection.prepare(`
            INSERT INTO sessions (
                session_id, user_id, customer_id, user_security_epoch,
                created_at_ms, last_activity_at_ms, idle_timeout_ms,
                idle_expires_at_ms, absolute_expires_at_ms, revoked_at_ms,
                version, authentication_connection_id
            ) VALUES (?, ?, ?, 0, 100000, 100000, 1800000, 1900000, 2000000, NULL, 0, 'test-connection')
        `).run(sessionId, userId, CUSTOMER_ID);
        connection.prepare(`
            INSERT INTO session_authentication_evidence (
                session_id, proof_version, proof_method, proof_user_verified,
                authenticated_at_ms, timestamp_precision_ms
            ) VALUES (?, 1, 'webauthn', 1, ?, ?)
        `).run(sessionId, EVIDENCE.proof.authenticated_at_ms, EVIDENCE.timestampPrecisionMs);
    }
};

const approveForCustomer = (writer: SqliteUnitOfWorkAdapter<undefined>, permissionIds: readonly string[]): void => {
    const connection = writer.connectionForInfrastructure;

    connection.prepare(`
        INSERT INTO customer_permission_catalog_approvals (customer_id, catalog_namespace, approved_at_ms)
        VALUES (?, 'orders', 1)
    `).run(CUSTOMER_ID);

    for (const permissionId of permissionIds) {
        connection.prepare(`
            INSERT INTO customer_permission_scope_approvals (customer_id, catalog_namespace, permission_id, approved_at_ms)
            VALUES (?, 'orders', ?, 1)
        `).run(CUSTOMER_ID, permissionId);
    }
};

const manifest = (
    catalogVersion: number,
    permissionIds: readonly string[],
    overrides: Readonly<{ catalogNamespace?: string; resourceIdentifier?: string }> = {}
) => ({
    catalogNamespace: overrides.catalogNamespace ?? 'orders',
    catalogVersion,
    resourceIdentifier: overrides.resourceIdentifier ?? RESOURCE,
    permissionIds: [...permissionIds],
});

const revisionOf = (value: ReturnType<typeof manifest>) => ({
    catalogVersion: value.catalogVersion,
    manifestSha256: createHash('sha256')
        .update(
            JSON.stringify({
                catalogNamespace: value.catalogNamespace,
                catalogVersion: value.catalogVersion,
                resourceIdentifier: value.resourceIdentifier,
                permissionIds: [...value.permissionIds].sort(),
            }),
            'utf8'
        )
        .digest('hex'),
});

const createPrincipal = (
    userId: string,
    sessionId: string,
    authenticationEvidence: CustomerSessionAuthenticationEvidence = EVIDENCE
): AuthenticatedCustomerPrincipal =>
    Object.freeze({
        userId,
        sessionId: parseUuidV7(sessionId),
        customerId: CUSTOMER_ID,
        userSecurityEpoch: 0,
        accessTokenExpiresAtMs: 1_500_000,
        sessionVersion: 0,
        authenticationConnectionId: 'test-connection',
        authenticationEvidence,
    });

const command = (
    manifestBody: unknown,
    authenticatedOperator: AuthenticatedCustomerPrincipal = createPrincipal(IMPORTER_USER_ID, IMPORTER_SESSION_ID)
): ImportPermissionCatalogCommand => ({ manifest: manifestBody, authenticatedOperator });

const readCatalog = (fixture: Fixture) =>
    fixture.runtime.runInTransaction(transaction => transaction.permissionCatalogs.findCatalog('orders'));

const readAudit = (writer: SqliteUnitOfWorkAdapter<undefined>): readonly Record<string, unknown>[] => {
    const rows = writer.connectionForInfrastructure
        .prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, event_id')
        .all() as readonly { readonly payload_json: string }[];

    return rows.map(row => JSON.parse(row.payload_json) as Record<string, unknown>);
};
