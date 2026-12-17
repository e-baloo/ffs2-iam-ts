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
import { CatalogPermissionCatalogAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogPermissionCatalogAuditEventFactoryAdapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import type { AuthenticatedCustomerPrincipal } from '../authentication/AuthenticateCustomerAccessTokenService';
import type { CustomerSessionAuthenticationEvidence } from '../ports/SessionRepositoryPort';
import type { ClockPort } from '../ports/ClockPort';
import { parseUnixTimestampSeconds } from '../../domain/durations/Duration';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import { ApprovePermissionCatalogService } from './ApprovePermissionCatalogService';
import type { ApprovePermissionCatalogCommand } from './ApprovePermissionCatalogService';

const CUSTOMER_ID = parseCustomerId('1000000001');
const IMPORTER_USER_ID = 'operator-importer';
const APPROVER_USER_ID = 'operator-approver';
const IMPORTER_SESSION_ID = '018f47a2-7b3c-7def-8abc-1234567890a1';
const APPROVER_SESSION_ID = '018f47a2-7b3c-7def-8abc-1234567890a2';
const CATALOG_REVISION = Object.freeze({ catalogVersion: 4, manifestSha256: 'a'.repeat(64) });
const NOW_MS = 1_000_000;
const UUID_V7S = Object.freeze([
    '018f47a2-7b3c-7def-8abc-1234567890ab',
    '018f47a2-7b3c-7def-8abc-1234567890ac',
    '018f47a2-7b3c-7def-8abc-1234567890ad',
    '018f47a2-7b3c-7def-8abc-1234567890ae',
    '018f47a2-7b3c-7def-8abc-1234567890af',
    '018f47a2-7b3c-7def-8abc-1234567890b0',
]);
const APPROVER_AUTHENTICATION_EVIDENCE: CustomerSessionAuthenticationEvidence = Object.freeze({
    proof: Object.freeze({
        version: 1,
        method: 'webauthn',
        uv: true,
        authenticated_at_ms: 900_000,
    }),
    timestampPrecisionMs: 1_000,
});

describe('ApprovePermissionCatalogService', () => {
    it('replaces the full customer scope set and commits approval/audit atomically', () => {
        withFixture(fixture => {
            const result = fixture.service.execute(command({ requestedPermissionIds: ['orders:order.read'] }));

            expect(result).toEqual({
                status: 'completed',
                value: {
                    catalogNamespace: 'orders',
                    customerId: CUSTOMER_ID,
                    revision: CATALOG_REVISION,
                    permissionIds: ['orders:order.read'],
                    change: 'created',
                },
            });
            expect(
                fixture.runtime.runInTransaction(transaction =>
                    transaction.permissionCatalogs.findCustomerApproval(CUSTOMER_ID, 'orders')
                )
            ).toEqual({ permissionIds: ['orders:order.read'] });
            expect(
                fixture.writer.connectionForInfrastructure
                    .prepare(`
                        SELECT approved_by_operator_user_id
                        FROM customer_permission_catalog_approvals
                        WHERE customer_id = ? AND catalog_namespace = 'orders'
                    `)
                    .get(CUSTOMER_ID)
            ).toEqual({ approved_by_operator_user_id: APPROVER_USER_ID });
            expect(readAudit(fixture.writer)).toEqual([
                expect.objectContaining({
                    action: 'authorization.catalog.approved',
                    reasonCode: 'completed',
                    actor: { kind: 'platform-operator', id: APPROVER_USER_ID },
                    subject: { type: 'permission-catalog', id: 'orders' },
                    scope: { customerId: CUSTOMER_ID },
                    catalogRevision: CATALOG_REVISION,
                }),
            ]);
        });
    });

    it('keeps catalog availability when the complete approved scope set is empty', () => {
        withFixture(fixture => {
            expect(fixture.service.execute(command({ requestedPermissionIds: [] }))).toMatchObject({
                status: 'completed',
                value: { change: 'created', permissionIds: [] },
            });
            expect(
                fixture.runtime.runInTransaction(transaction =>
                    transaction.permissionCatalogs.findCustomerApproval(CUSTOMER_ID, 'orders')
                )
            ).toEqual({ permissionIds: [] });
            expect(
                fixture.writer.connectionForInfrastructure
                    .prepare('SELECT count(*) AS count FROM customer_permission_catalog_approvals')
                    .get()
            ).toEqual({ count: 1 });
            expect(
                fixture.writer.connectionForInfrastructure
                    .prepare('SELECT count(*) AS count FROM customer_permission_scope_approvals')
                    .get()
            ).toEqual({ count: 0 });
        });
    });

    it('does not append a second success event for an identical replacement', () => {
        withFixture(fixture => {
            fixture.service.execute(command({ requestedPermissionIds: ['orders:order.read'] }));

            expect(fixture.service.execute(command({ requestedPermissionIds: ['orders:order.read'] }))).toMatchObject({
                status: 'completed',
                value: { change: 'unchanged' },
            });
            expect(readAudit(fixture.writer)).toHaveLength(1);
        });
    });

    it('replaces rather than merges previously approved PermissionIds', () => {
        withFixture(fixture => {
            fixture.service.execute(command({ requestedPermissionIds: ['orders:order.read', 'orders:order.write'] }));

            expect(fixture.service.execute(command({ requestedPermissionIds: ['orders:order.write'] }))).toMatchObject({
                status: 'completed',
                value: { change: 'replaced', permissionIds: ['orders:order.write'] },
            });
            expect(
                fixture.runtime.runInTransaction(transaction =>
                    transaction.permissionCatalogs.findCustomerApproval(CUSTOMER_ID, 'orders')
                )
            ).toEqual({ permissionIds: ['orders:order.write'] });
            expect(readAudit(fixture.writer)).toHaveLength(2);
        });
    });

    it('records the http origin only when the caller says so, on success and on denial', () => {
        withFixture(fixture => {
            const denied = fixture.service.execute({
                ...command({ authenticatedOperator: IMPORTER_PRINCIPAL }),
                origin: 'http',
            });
            const completed = fixture.service.execute({ ...command(), origin: 'http' });
            const internal = fixture.service.execute({
                ...command({ requestedPermissionIds: [] }),
                origin: 'anything-else' as never,
            });

            expect([denied.status, completed.status, internal.status]).toEqual(['denied', 'completed', 'completed']);
            expect(readAudit(fixture.writer).map(event => event.origin)).toEqual(['http', 'http', 'internal']);
        });
    });

    it('rejects the importer as approver and leaves policy rows unchanged', () => {
        withFixture(fixture => {
            const result = fixture.service.execute(
                command({
                    requestedPermissionIds: ['orders:order.read'],
                    authenticatedOperator: IMPORTER_PRINCIPAL,
                })
            );

            expect(result).toEqual({
                status: 'denied',
                reasonCode: 'approver-not-authorized',
                auditPersisted: true,
            });
            expect(
                fixture.runtime.runInTransaction(transaction =>
                    transaction.permissionCatalogs.findCustomerApproval(CUSTOMER_ID, 'orders')
                )
            ).toBeUndefined();
            expect(readAudit(fixture.writer)).toEqual([
                expect.objectContaining({
                    action: 'authorization.catalog.approval_denied',
                    reasonCode: 'approver-not-authorized',
                    actor: { kind: 'platform-operator', id: IMPORTER_USER_ID },
                }),
            ]);
        });
    });

    it('rejects authentication evidence whose proof is stale', () => {
        withFixture(fixture => {
            fixture.writer.connectionForInfrastructure.prepare(`
                UPDATE session_authentication_evidence
                SET authenticated_at_ms = 700000
                WHERE session_id = ?
            `).run(APPROVER_SESSION_ID);
            const stale = fixture.service.execute(
                command({
                    requestedPermissionIds: ['orders:order.read'],
                    authenticatedOperator: createPrincipal(APPROVER_USER_ID, APPROVER_SESSION_ID, {
                        proof: Object.freeze({
                            ...APPROVER_AUTHENTICATION_EVIDENCE.proof,
                            authenticated_at_ms: 700_000,
                        }),
                        timestampPrecisionMs: APPROVER_AUTHENTICATION_EVIDENCE.timestampPrecisionMs,
                    }),
                })
            );

            expect(stale).toMatchObject({ status: 'denied', reasonCode: 'approver-not-authorized' });
            expect(
                fixture.runtime.runInTransaction(transaction =>
                    transaction.permissionCatalogs.findCustomerApproval(CUSTOMER_ID, 'orders')
                )
            ).toBeUndefined();
            expect(readAudit(fixture.writer).map(event => event.reasonCode)).toEqual(['approver-not-authorized']);
        });
    });

    it('rejects a revision that is no longer imported', () => {
        withFixture(fixture => {
            const staleRevision = fixture.service.execute(
                command({
                    requestedPermissionIds: ['orders:order.read'],
                    expectedRevision: Object.freeze({ catalogVersion: 3, manifestSha256: 'b'.repeat(64) }),
                })
            );

            expect(staleRevision).toMatchObject({ status: 'denied', reasonCode: 'revision-not-imported' });
            expect(
                fixture.runtime.runInTransaction(transaction =>
                    transaction.permissionCatalogs.findCustomerApproval(CUSTOMER_ID, 'orders')
                )
            ).toBeUndefined();
            expect(readAudit(fixture.writer).map(event => event.reasonCode)).toEqual(['revision-not-imported']);
        });
    });

    it('rejects an operator binding that is no longer active', () => {
        withFixture(fixture => {
            fixture.writer.connectionForInfrastructure.prepare(`
                UPDATE platform_operator_bindings
                SET status = 'revoked', revoked_at_ms = ?
                WHERE user_id = ?
            `).run(NOW_MS, APPROVER_USER_ID);

            const result = fixture.service.execute(command());

            expect(result).toMatchObject({ status: 'denied', reasonCode: 'approver-not-authorized' });
            expect(
                fixture.runtime.runInTransaction(transaction =>
                    transaction.permissionCatalogs.findCustomerApproval(CUSTOMER_ID, 'orders')
                )
            ).toBeUndefined();
        });
    });

    it('rechecks proof freshness immediately before the approval effect', () => {
        let clockReads = 0;
        const advancingClock: ClockPort = {
            now: vi.fn(() =>
                parseUnixTimestampSeconds(clockReads++ === 0 ? NOW_MS / 1_000 : (NOW_MS + 300_000) / 1_000)
            ),
        };

        withFixture(
            fixture => {
                const service = new ApprovePermissionCatalogService(
                    fixture.runtime,
                    advancingClock,
                    new CatalogPermissionCatalogAuditEventFactoryAdapter({
                        generate: vi.fn(() => parseUuidV7(UUID_V7S[0]!)),
                    }),
                    0
                );
                const result = service.execute(command({ requestedPermissionIds: ['orders:order.read'] }));

                expect(result).toMatchObject({ status: 'denied', reasonCode: 'approver-not-authorized' });
                expect(
                    fixture.runtime.runInTransaction(transaction =>
                        transaction.permissionCatalogs.findCustomerApproval(CUSTOMER_ID, 'orders')
                    )
                ).toBeUndefined();
                expect(readAudit(fixture.writer)).toHaveLength(1);
            },
            { now: vi.fn(() => parseUnixTimestampSeconds(NOW_MS / 1_000)) }
        );
    });

    it('rejects PermissionIds outside the imported catalog and audits only the resolved target', () => {
        withFixture(fixture => {
            const result = fixture.service.execute(
                command({ requestedPermissionIds: ['orders:order.refund'] })
            );

            expect(result).toMatchObject({ status: 'denied', reasonCode: 'invalid-command' });
            expect(
                fixture.runtime.runInTransaction(transaction =>
                    transaction.permissionCatalogs.findCustomerApproval(CUSTOMER_ID, 'orders')
                )
            ).toBeUndefined();
            expect(readAudit(fixture.writer)).toEqual([
                expect.objectContaining({
                    action: 'authorization.catalog.approval_denied',
                    reasonCode: 'invalid-command',
                    subject: { type: 'permission-catalog', id: 'orders' },
                    scope: { customerId: CUSTOMER_ID },
                    catalogRevision: CATALOG_REVISION,
                }),
            ]);
        });
    });

    it('rolls back approval state when the success outbox append fails', () => {
        withFixture(fixture => {
            fixture.writer.connectionForInfrastructure.exec(`
                CREATE TRIGGER reject_test_outbox_insert
                BEFORE INSERT ON outbox_events
                BEGIN
                    SELECT RAISE(ABORT, 'test outbox unavailable');
                END;
            `);

            expect(() => fixture.service.execute(command())).toThrow('test outbox unavailable');
            expect(
                fixture.writer.connectionForInfrastructure
                    .prepare('SELECT count(*) AS count FROM customer_permission_catalog_approvals')
                    .get()
            ).toEqual({ count: 0 });
            expect(
                fixture.writer.connectionForInfrastructure
                    .prepare('SELECT count(*) AS count FROM customer_permission_scope_approvals')
                    .get()
            ).toEqual({ count: 0 });
            expect(readAudit(fixture.writer)).toHaveLength(0);
        });
    });

    it('reports an unaudited denial when the denial outbox append fails', () => {
        withFixture(fixture => {
            fixture.writer.connectionForInfrastructure.exec(`
                CREATE TRIGGER reject_test_outbox_insert
                BEFORE INSERT ON outbox_events
                BEGIN
                    SELECT RAISE(ABORT, 'test outbox unavailable');
                END;
            `);

            expect(fixture.service.execute(command({ authenticatedOperator: IMPORTER_PRINCIPAL }))).toEqual({
                status: 'denied',
                reasonCode: 'approver-not-authorized',
                auditPersisted: false,
            });
            expect(
                fixture.writer.connectionForInfrastructure
                    .prepare('SELECT count(*) AS count FROM customer_permission_catalog_approvals')
                    .get()
            ).toEqual({ count: 0 });
        });
    });
});

type Fixture = Readonly<{
    runtime: SqliteApplicationRuntime;
    writer: SqliteUnitOfWorkAdapter<undefined>;
    service: ApprovePermissionCatalogService;
}>;

const withFixture = (run: (fixture: Fixture) => void, clock: ClockPort = {
    now: vi.fn(() => parseUnixTimestampSeconds(NOW_MS / 1_000)),
}): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-catalog-approval-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const writer = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        seedApprovalContext(writer);
        let nextUuid = 0;
        const auditEvents = new CatalogPermissionCatalogAuditEventFactoryAdapter({
            generate: vi.fn(() => parseUuidV7(UUID_V7S[nextUuid++] ?? UUID_V7S[UUID_V7S.length - 1]!)),
        });
        const service = new ApprovePermissionCatalogService(runtime, clock, auditEvents, 0);

        run({ runtime, writer, service });
    } finally {
        writer.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};

const seedApprovalContext = (writer: SqliteUnitOfWorkAdapter<undefined>): void => {
    const connection = writer.connectionForInfrastructure;

    connection.prepare(`
        INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
        VALUES (?, 'Approval test customer', 'active', 1, 1)
    `).run(CUSTOMER_ID);

    for (const [userId, sessionId] of [
        [IMPORTER_USER_ID, IMPORTER_SESSION_ID],
        [APPROVER_USER_ID, APPROVER_SESSION_ID],
    ] as const) {
        connection.prepare(`
            INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms)
            VALUES (?, 'active', 0, 1, 1)
        `).run(userId);
        connection.prepare(`
            INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms)
            VALUES (?, 'active', 1, NULL)
        `).run(userId);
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
        `).run(
            sessionId,
            APPROVER_AUTHENTICATION_EVIDENCE.proof.authenticated_at_ms,
            APPROVER_AUTHENTICATION_EVIDENCE.timestampPrecisionMs
        );
    }

    connection.prepare(`
        INSERT INTO permission_catalogs (
            catalog_namespace, resource_identifier, catalog_version, manifest_sha256,
            imported_at_ms, imported_by_operator_user_id
        ) VALUES (
            'orders', 'https://api.example.test/orders', ?, ?, 1, ?
        )
    `).run(CATALOG_REVISION.catalogVersion, CATALOG_REVISION.manifestSha256, IMPORTER_USER_ID);
    connection.prepare(`
        INSERT INTO permission_catalog_entries (catalog_namespace, permission_id)
        VALUES ('orders', 'orders:order.read'), ('orders', 'orders:order.write')
    `).run();
};

const command = (input: Partial<ApprovePermissionCatalogCommand> = {}): ApprovePermissionCatalogCommand => ({
    customerId: CUSTOMER_ID,
    catalogNamespace: 'orders',
    expectedRevision: CATALOG_REVISION,
    requestedPermissionIds: ['orders:order.read'],
    authenticatedOperator: APPROVER_PRINCIPAL,
    ...input,
});

const createPrincipal = (
    userId: string,
    sessionId: string,
    authenticationEvidence: CustomerSessionAuthenticationEvidence = APPROVER_AUTHENTICATION_EVIDENCE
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

const APPROVER_PRINCIPAL = createPrincipal(APPROVER_USER_ID, APPROVER_SESSION_ID);
const IMPORTER_PRINCIPAL = createPrincipal(IMPORTER_USER_ID, IMPORTER_SESSION_ID);

const readAudit = (writer: SqliteUnitOfWorkAdapter<undefined>): readonly Record<string, unknown>[] => {
    const rows = writer.connectionForInfrastructure
        .prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, event_id')
        .all() as readonly { readonly payload_json: string }[];

    return rows.map(row => JSON.parse(row.payload_json) as Record<string, unknown>);
};
