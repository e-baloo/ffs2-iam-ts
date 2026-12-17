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
import { CatalogPermissionCatalogAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogPermissionCatalogAuditEventFactoryAdapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import type { AuthenticatedCustomerPrincipal } from '../authentication/AuthenticateCustomerAccessTokenService';
import { parseUnixTimestampSeconds } from '../../domain/durations/Duration';
import { parseCustomerId, parseTenantId } from '../../domain/identifiers';
import { createTenantKey } from '../../domain/organization';
import { parseUuidV7 } from '../../types/UuidV7';
import { RevokePermissionCatalogApprovalService } from './RevokePermissionCatalogApprovalService';

const ALPHA = parseCustomerId('1000000001');
const BETA = parseCustomerId('1000000002');
const OPERATOR_ID = 'operator-1';
const PLAIN_USER_ID = 'plain-user';
const OPERATOR_SESSION_ID = '018f47a2-7b3c-7def-8abc-00000000b001';
const PLAIN_SESSION_ID = '018f47a2-7b3c-7def-8abc-00000000b002';
const REVISION = Object.freeze({ catalogVersion: 3, manifestSha256: 'c'.repeat(64) });
const NOW_MS = 1_000_000;

describe('RevokePermissionCatalogApprovalService', () => {
    it('withdraws availability and scope approvals for one customer only, with one audit event', () => {
        withFixture(f => {
            expect(f.service.execute(f.command())).toEqual({
                status: 'completed',
                value: {
                    catalogNamespace: 'crm',
                    customerId: ALPHA,
                    revision: REVISION,
                    revokedPermissionIds: ['crm:contact.read', 'crm:contact.write'],
                },
            });

            expect(f.approval(ALPHA)).toBeUndefined();
            expect(f.approval(BETA)).toEqual({ permissionIds: ['crm:contact.read'] }); // other customers keep their approval
            expect(f.runtime.runInTransaction(tx => tx.permissionCatalogs.findCatalog('crm'))).toMatchObject({
                revision: REVISION,
                permissionIds: ['crm:contact.admin', 'crm:contact.read', 'crm:contact.write'],
            }); // the imported catalog is untouched
            expect(f.audit()).toEqual([
                expect.objectContaining({
                    action: 'authorization.catalog.revoked',
                    reasonCode: 'completed',
                    actor: { kind: 'platform-operator', id: OPERATOR_ID },
                    subject: { type: 'permission-catalog', id: 'crm' },
                    scope: { customerId: ALPHA },
                    catalogRevision: REVISION,
                }),
            ]);

            // Revocation is final until a new explicit approval; a second attempt is a denial, not a no-op success.
            expect(f.service.execute(f.command())).toMatchObject({ status: 'denied', reasonCode: 'approval-not-found' });
            f.runtime.runInTransaction(tx =>
                tx.permissionCatalogs.replaceCustomerApproval({
                    customerId: ALPHA,
                    catalogNamespace: 'crm',
                    permissionIds: ['crm:contact.read'],
                    approvedAtMs: 5,
                    approvedByOperatorUserId: OPERATOR_ID,
                })
            );
            expect(f.approval(ALPHA)).toEqual({ permissionIds: ['crm:contact.read'] });
        });
    });

    it('also revokes an availability approval whose scope set is empty', () => {
        withFixture(f => {
            f.setApproval(ALPHA, []);

            expect(f.service.execute(f.command())).toMatchObject({
                status: 'completed',
                value: { revokedPermissionIds: [] },
            });
            expect(f.approval(ALPHA)).toBeUndefined();
        });
    });

    it('refuses whole, without cascade, while any role of that customer still allows or denies a catalog permission', () => {
        withFixture(f => {
            f.createRole('r-allow', { kind: 'customer', customerId: ALPHA }, ['crm:contact.read'], []);
            f.createRole('r-deny', { kind: 'tenant', tenantKey: createTenantKey(ALPHA, parseTenantId('paris')) }, [], ['crm:contact.admin']);
            f.createRole('r-other-ns', { kind: 'customer', customerId: ALPHA }, [], [], 'other');
            f.createRole('r-beta', { kind: 'customer', customerId: BETA }, ['crm:contact.read'], []);

            expect(f.service.execute(f.command())).toMatchObject({ status: 'denied', reasonCode: 'role-references-remain' });
            expect(f.approval(ALPHA)).toEqual({ permissionIds: ['crm:contact.read', 'crm:contact.write'] });
            expect(f.roleEntryCount()).toBe(2 + 0 + 1); // nothing was cascaded away
            expect(f.audit()).toEqual([
                expect.objectContaining({
                    action: 'authorization.catalog.revocation_denied',
                    reasonCode: 'role-references-remain',
                    subject: { type: 'permission-catalog', id: 'crm' },
                    scope: { customerId: ALPHA },
                    catalogRevision: REVISION,
                }),
            ]);

            f.removeRoleEntries('r-allow');
            expect(f.service.execute(f.command())).toMatchObject({ reasonCode: 'role-references-remain' }); // the tenant Deny still counts
            f.removeRoleEntries('r-deny');
            // A role of another customer never fences, and neither does an unrelated namespace.
            expect(f.service.execute(f.command())).toMatchObject({ status: 'completed' });
            expect(f.roleEntryCount()).toBe(1);
        });
    });

    it('denies unknown catalogs, unapproved customers and malformed commands with unresolved data omitted', () => {
        withFixture(f => {
            expect(f.service.execute(f.command({ catalogNamespace: 'erp' }))).toMatchObject({ reasonCode: 'catalog-not-found' });
            expect(f.service.execute(f.command({ customerId: '1000000009' }))).toMatchObject({ reasonCode: 'approval-not-found' });
            expect(f.service.execute(f.command({ catalogNamespace: 'bc-iam' }))).toMatchObject({ reasonCode: 'invalid-command' });
            expect(f.service.execute(f.command({ catalogNamespace: 'Not A Slug' }))).toMatchObject({ reasonCode: 'invalid-command' });
            expect(f.service.execute(f.command({ customerId: 'abc' }))).toMatchObject({ reasonCode: 'invalid-command' });

            expect(f.audit().map(e => [e.reasonCode, e.subject, e.scope])).toEqual([
                ['catalog-not-found', undefined, { customerId: ALPHA }],
                ['approval-not-found', { type: 'permission-catalog', id: 'crm' }, { customerId: '1000000009' }],
                ['invalid-command', undefined, undefined],
                ['invalid-command', undefined, undefined],
                ['invalid-command', undefined, undefined],
            ]);
            expect(f.approval(ALPHA)).toBeDefined();
        });
    });

    it('records the http origin only when the caller says so, on success and on denial', () => {
        withFixture(f => {
            const denied = f.service.execute(f.command({ authenticatedOperator: f.plainUser, origin: 'http' }));
            const completed = f.service.execute(f.command({ origin: 'http' }));
            f.setApproval(ALPHA, ['crm:contact.read']);
            const internal = f.service.execute(f.command({ origin: 'anything-else' }));

            expect([denied.status, completed.status, internal.status]).toEqual(['denied', 'completed', 'completed']);
            expect(f.audit().map(event => event.origin)).toEqual(['http', 'http', 'internal']);
        });
    });

    it('requires an active platform operator with strictly fresh proof, and reveals nothing to anyone else', () => {
        withFixture(f => {
            const attempt = (authenticatedOperator: unknown, input: Record<string, unknown> = {}) =>
                f.service.execute(f.command({ authenticatedOperator, ...input }));

            expect(attempt(f.plainUser)).toMatchObject({ status: 'denied', reasonCode: 'operator-not-authorized' });
            expect(attempt(f.plainUser, { catalogNamespace: 'erp' })).toMatchObject({ reasonCode: 'operator-not-authorized' });
            expect(attempt(undefined)).toMatchObject({ reasonCode: 'operator-not-authorized' });
            f.setNowMs(1_200_000); // exactly PT5M after the proof: strictly stale
            expect(attempt(f.operator)).toMatchObject({ reasonCode: 'operator-not-authorized' });

            expect(f.approval(ALPHA)).toBeDefined();
            expect(f.audit().map(e => [e.reasonCode, (e.actor as { kind: string } | undefined)?.kind, e.subject])).toEqual([
                ['operator-not-authorized', 'user', undefined],
                ['operator-not-authorized', 'user', undefined],
                ['operator-not-authorized', undefined, undefined],
                ['operator-not-authorized', 'platform-operator', undefined],
            ]);
        });
    });

    it('commits the revocation with its audit event, or neither', () => {
        withFixture(f => {
            f.writer.connectionForInfrastructure.exec(`
                CREATE TRIGGER reject_test_outbox_insert BEFORE INSERT ON outbox_events
                BEGIN SELECT RAISE(ABORT, 'test outbox unavailable'); END;
            `);

            expect(() => f.service.execute(f.command())).toThrow('test outbox unavailable');
            expect(f.approval(ALPHA)).toEqual({ permissionIds: ['crm:contact.read', 'crm:contact.write'] });
            expect(f.service.execute(f.command({ authenticatedOperator: f.plainUser }))).toEqual({
                status: 'denied',
                reasonCode: 'operator-not-authorized',
                auditPersisted: false,
            });
        });
    });
});

type Fixture = ReturnType<typeof createFixture>;

const createFixture = (runtime: SqliteApplicationRuntime, writer: SqliteUnitOfWorkAdapter<undefined>) => {
    let nowMs = NOW_MS;
    let counter = 0;
    const clock = { now: () => parseUnixTimestampSeconds(nowMs / 1_000) };
    const auditEvents = new CatalogPermissionCatalogAuditEventFactoryAdapter({
        generate: () => parseUuidV7(`018f47a2-7b3c-7def-8abc-${(++counter).toString(16).padStart(12, '0')}`),
    });
    const operator = principal(OPERATOR_ID, OPERATOR_SESSION_ID);
    const plainUser = principal(PLAIN_USER_ID, PLAIN_SESSION_ID);
    const db = writer.connectionForInfrastructure;

    return {
        runtime,
        writer,
        operator,
        plainUser,
        service: new RevokePermissionCatalogApprovalService(runtime, clock, auditEvents, 0),
        command: (input: Record<string, unknown> = {}) =>
            ({ customerId: ALPHA, catalogNamespace: 'crm', authenticatedOperator: operator, ...input }) as never,
        setNowMs: (value: number) => {
            nowMs = value;
        },
        approval: (customerId: string) =>
            runtime.runInTransaction(tx => tx.permissionCatalogs.findCustomerApproval(parseCustomerId(customerId), 'crm')),
        setApproval: (customerId: string, permissionIds: readonly string[]) =>
            runtime.runInTransaction(tx =>
                tx.permissionCatalogs.replaceCustomerApproval({
                    customerId: parseCustomerId(customerId),
                    catalogNamespace: 'crm',
                    permissionIds,
                    approvedAtMs: 2,
                    approvedByOperatorUserId: OPERATOR_ID,
                })
            ),
        createRole: (
            roleId: string,
            scope: Parameters<SqliteApplicationRuntimeTx['createRole']>[0]['scope'],
            allow: readonly string[],
            deny: readonly string[],
            namespace = 'crm'
        ) =>
            runtime.runInTransaction(tx =>
                tx.roles.createRole({
                    roleId,
                    name: roleId,
                    scope,
                    permissionIds: namespace === 'crm' ? allow : [],
                    deniedPermissionIds: namespace === 'crm' ? deny : [],
                    createdAtMs: 1,
                })
            ),
        removeRoleEntries: (roleId: string) => {
            db.prepare('DELETE FROM role_permissions WHERE role_id = ?').run(roleId);
        },
        roleEntryCount: () => (db.prepare('SELECT count(*) AS count FROM role_permissions').get() as { count: number }).count,
        audit: (): readonly Record<string, unknown>[] =>
            (
                db.prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, rowid').all() as readonly {
                    payload_json: string;
                }[]
            ).map(row => JSON.parse(row.payload_json) as Record<string, unknown>),
    };
};

type SqliteApplicationRuntimeTx = Parameters<Parameters<SqliteApplicationRuntime['runInTransaction']>[0]>[0]['roles'];

const withFixture = (run: (fixture: Fixture) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-catalog-revocation-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const writer = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        seed(writer, runtime);
        run(createFixture(runtime, writer));
    } finally {
        writer.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};

const principal = (userId: string, sessionId: string): AuthenticatedCustomerPrincipal =>
    Object.freeze({
        userId,
        sessionId: parseUuidV7(sessionId),
        customerId: ALPHA,
        userSecurityEpoch: 0,
        accessTokenExpiresAtMs: 1_500_000,
        sessionVersion: 0,
        authenticationConnectionId: 'test-connection',
        authenticationEvidence: Object.freeze({
            proof: Object.freeze({ version: 1, method: 'webauthn', uv: true, authenticated_at_ms: 900_000 }),
            timestampPrecisionMs: 1_000,
        }),
    }) as AuthenticatedCustomerPrincipal;

const seed = (writer: SqliteUnitOfWorkAdapter<undefined>, runtime: SqliteApplicationRuntime): void => {
    const db = writer.connectionForInfrastructure;
    const customer = db.prepare(
        "INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, 'active', 1, 1)"
    );
    customer.run(ALPHA, 'Alpha');
    customer.run(BETA, 'Beta');
    db.prepare(
        "INSERT INTO tenant_refs (customer_id, tenant_id, label, status, source_revision, updated_at_ms) VALUES (?, 'paris', 'Paris', 'active', 1, 1)"
    ).run(ALPHA);

    for (const [userId, sessionId] of [
        [OPERATOR_ID, OPERATOR_SESSION_ID],
        [PLAIN_USER_ID, PLAIN_SESSION_ID],
    ] as const) {
        db.prepare("INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, 'active', 0, 1, 1)").run(userId);
        db.prepare("INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, 'active', 1, 1)").run(userId, ALPHA);
        db.prepare(`
            INSERT INTO sessions (
                session_id, user_id, customer_id, user_security_epoch, created_at_ms, last_activity_at_ms,
                idle_timeout_ms, idle_expires_at_ms, absolute_expires_at_ms, revoked_at_ms, version, authentication_connection_id
            ) VALUES (?, ?, ?, 0, 100000, 100000, 1800000, 1900000, 2000000, NULL, 0, 'test-connection')
        `).run(sessionId, userId, ALPHA);
        db.prepare(`
            INSERT INTO session_authentication_evidence (
                session_id, proof_version, proof_method, proof_user_verified, authenticated_at_ms, timestamp_precision_ms
            ) VALUES (?, 1, 'webauthn', 1, 900000, 1000)
        `).run(sessionId);
    }

    db.prepare("INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms) VALUES (?, 'active', 1, NULL)").run(OPERATOR_ID);
    db.prepare(`
        INSERT INTO permission_catalogs (
            catalog_namespace, resource_identifier, catalog_version, manifest_sha256, imported_at_ms, imported_by_operator_user_id
        ) VALUES ('crm', 'https://api.example.test/crm', ?, ?, 1, ?)
    `).run(REVISION.catalogVersion, REVISION.manifestSha256, OPERATOR_ID);
    db.prepare(
        "INSERT INTO permission_catalog_entries (catalog_namespace, permission_id) VALUES ('crm', 'crm:contact.read'), ('crm', 'crm:contact.write'), ('crm', 'crm:contact.admin')"
    ).run();

    for (const [customerId, permissionIds] of [
        [ALPHA, ['crm:contact.read', 'crm:contact.write']],
        [BETA, ['crm:contact.read']],
    ] as const) {
        runtime.runInTransaction(tx =>
            tx.permissionCatalogs.replaceCustomerApproval({
                customerId,
                catalogNamespace: 'crm',
                permissionIds,
                approvedAtMs: 1,
                approvedByOperatorUserId: OPERATOR_ID,
            })
        );
    }
};
