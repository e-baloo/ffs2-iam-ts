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
import { CatalogRoleManagementAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogRoleManagementAuditEventFactoryAdapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import type { AuthenticatedCustomerPrincipal } from '../authentication/AuthenticateCustomerAccessTokenService';
import {
    CUSTOMER_IAM_ADMIN_PERMISSION_IDS,
    CUSTOMER_IAM_ADMIN_ROLE_NAME,
    IAM_ADMINISTRATIVE_PERMISSIONS,
} from '../../domain/authorization/IamAdministrativePermissions';
import { parseUnixTimestampSeconds } from '../../domain/durations/Duration';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import { AuthorizeCustomerOperationService } from './AuthorizeCustomerOperationService';
import { ProvisionCustomerIamAdminService } from './ProvisionCustomerIamAdminService';

const ALPHA = parseCustomerId('1000000001');
const BETA = parseCustomerId('1000000002');
const SUSPENDED = parseCustomerId('1000000003');
const OPERATOR_ID = 'operator-1';
const PLAIN_USER_ID = 'plain-user';
const FIRST_ADMIN = 'first-admin';
const SECOND_ADMIN = 'second-admin';
const NOW_MS = 1_000_000;
const OPERATOR_SESSION = '018f47a2-7b3c-7def-8abc-00000000b001';
const PLAIN_SESSION = '018f47a2-7b3c-7def-8abc-00000000b002';
const FIRST_ADMIN_SESSION = '018f47a2-7b3c-7def-8abc-00000000b003';

describe('ProvisionCustomerIamAdminService', () => {
    it('creates the customer admin role with the exact frozen set and assigns it, with one audit event per change', () => {
        withFixture(f => {
            const result = f.provision(FIRST_ADMIN);

            expect(result.status).toBe('completed');
            const value = result.status === 'completed' ? result.value : undefined;
            expect(value).toMatchObject({ userId: FIRST_ADMIN, roleCreated: true });

            const role = f.runtime.runInTransaction(tx => tx.roles.findRole(value!.roleId));
            expect(role).toMatchObject({ scope: { kind: 'customer', customerId: ALPHA }, deniedPermissionIds: [] });
            expect([...role!.permissionIds].sort()).toEqual([...CUSTOMER_IAM_ADMIN_PERMISSION_IDS].sort());
            expect(f.runtime.runInTransaction(tx => tx.roles.findRoleIdByScopeAndName(
                { kind: 'customer', customerId: ALPHA },
                CUSTOMER_IAM_ADMIN_ROLE_NAME
            ))).toBe(value!.roleId);
            expect(f.runtime.runInTransaction(tx => tx.roles.hasUserRoleAssignment(FIRST_ADMIN, value!.roleId))).toBe(true);

            expect(f.audit().map(e => [e.action, e.reasonCode, e.permissionId, e.principalId])).toEqual([
                ['authorization.role.created', 'completed', undefined, undefined],
                ...CUSTOMER_IAM_ADMIN_PERMISSION_IDS.map(id => ['authorization.role.permission_added', 'completed', id, undefined]),
                ['authorization.role.assignment_created', 'completed', undefined, FIRST_ADMIN],
            ]);
            expect(f.audit().every(e => (e.actor as { kind: string; id: string }).id === OPERATOR_ID)).toBe(true);
            expect(f.audit().every(e => (e.scope as { customerId: string }).customerId === ALPHA)).toBe(true);
            expect(JSON.stringify(f.audit())).not.toContain(CUSTOMER_IAM_ADMIN_ROLE_NAME); // names never reach audit
        });
    });

    it('records the origin of the call: http only when the route says so, internal otherwise, for success and denial', () => {
        withFixture(f => {
            expect(f.provision(FIRST_ADMIN).status).toBe('completed');
            expect(f.audit().every(e => e.origin === 'internal')).toBe(true);

            const before = f.audit().length;

            expect(f.provisionFrom('http', SECOND_ADMIN).status).toBe('completed');
            expect(f.provisionFrom('http', SECOND_ADMIN)).toMatchObject({ status: 'denied', reasonCode: 'assignment-already-exists' });
            expect(f.audit().slice(before).map(e => e.origin)).toEqual(['http', 'http']);

            expect(f.provisionFrom('grpc', 'ghost').status).toBe('denied');
            expect(f.audit().at(-1)?.origin).toBe('internal');
        });
    });

    it('adds further administrators to the same role and refuses to assign twice', () => {
        withFixture(f => {
            const first = f.provision(FIRST_ADMIN);
            const second = f.provision(SECOND_ADMIN);

            expect(first.status === 'completed' && second.status === 'completed').toBe(true);
            expect(second.status === 'completed' ? second.value : undefined).toMatchObject({
                roleCreated: false,
                roleId: first.status === 'completed' ? first.value.roleId : '',
            });
            expect(f.roleCount()).toBe(1);
            expect(f.audit().slice(CUSTOMER_IAM_ADMIN_PERMISSION_IDS.length + 2).map(e => [e.action, e.principalId])).toEqual([
                ['authorization.role.assignment_created', SECOND_ADMIN],
            ]);

            expect(f.provision(FIRST_ADMIN)).toMatchObject({ status: 'denied', reasonCode: 'assignment-already-exists' });
            expect(f.audit().at(-1)).toMatchObject({
                action: 'authorization.role.assignment_creation_denied',
                reasonCode: 'assignment-already-exists',
                principalId: FIRST_ADMIN,
            });
            expect(f.roleCount()).toBe(1);
        });
    });

    it('gives the new administrator the IAM administrative permissions in their own customer only', async () => {
        await withFixture(async f => {
            const decide = (permissionId: string) =>
                f.authorizer.execute({ accessToken: 'first-admin', permissionId, target: { kind: 'customer' }, requireRecentProof: false });

            await expect(decide(IAM_ADMINISTRATIVE_PERMISSIONS.roleRead)).resolves.toEqual({
                status: 'denied',
                reason: 'no-role-assignment',
            });

            f.provision(FIRST_ADMIN);

            for (const permissionId of CUSTOMER_IAM_ADMIN_PERMISSION_IDS) {
                await expect(decide(permissionId)).resolves.toMatchObject({ status: 'allowed' });
            }

            // Not an operator, not a platform privilege and nothing beyond the frozen set.
            await expect(decide('bc-iam:role.manage')).resolves.toMatchObject({ status: 'denied' });
            expect(f.runtime.runInTransaction(tx => tx.platformOperators.findPlatformOperatorStatus(FIRST_ADMIN))).toBeUndefined();
        });
    });

    it('requires an active platform operator with strictly fresh proof and mutates nothing otherwise', () => {
        withFixture(f => {
            expect(f.provision(FIRST_ADMIN, ALPHA, f.plainUser)).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            expect(f.provision(FIRST_ADMIN, ALPHA, undefined)).toMatchObject({ reasonCode: 'actor-not-authorized' });
            expect(f.provision(FIRST_ADMIN, ALPHA, { ...f.operator, userId: 'ghost' })).toMatchObject({ reasonCode: 'actor-not-authorized' });
            f.setNowMs(1_200_000); // proof authenticated at 900 000 ms is exactly PT5M old: strictly stale
            expect(f.provision(FIRST_ADMIN)).toMatchObject({ reasonCode: 'actor-not-authorized' });

            expect(f.roleCount()).toBe(0);
            expect(f.audit().map(e => [e.action, e.reasonCode, (e.actor as { kind: string } | undefined)?.kind])).toEqual([
                ['authorization.role.assignment_creation_denied', 'actor-not-authorized', 'user'],
                ['authorization.role.assignment_creation_denied', 'actor-not-authorized', undefined],
                ['authorization.role.assignment_creation_denied', 'actor-not-authorized', 'user'],
                ['authorization.role.assignment_creation_denied', 'actor-not-authorized', 'platform-operator'],
            ]);
        });
    });

    it('rejects invalid input, unavailable customers and Users without an active membership, creating no role', () => {
        withFixture(f => {
            expect(f.provision('', ALPHA)).toMatchObject({ reasonCode: 'invalid-command' });
            expect(f.provision('x'.repeat(129), ALPHA)).toMatchObject({ reasonCode: 'invalid-command' });
            expect(f.provision(FIRST_ADMIN, 'not-a-customer' as never)).toMatchObject({ reasonCode: 'invalid-command' });
            expect(f.provision(FIRST_ADMIN, '1000000009' as never)).toMatchObject({ reasonCode: 'scope-unavailable' }); // unknown customer
            expect(f.provision(FIRST_ADMIN, SUSPENDED)).toMatchObject({ reasonCode: 'scope-unavailable' });
            expect(f.provision(FIRST_ADMIN, BETA)).toMatchObject({ reasonCode: 'scope-unavailable' }); // no Beta membership
            expect(f.provision('outsider')).toMatchObject({ reasonCode: 'scope-unavailable' }); // active User, no membership
            expect(f.provision('ghost')).toMatchObject({ reasonCode: 'principal-unavailable' });
            expect(f.provision('suspended-user')).toMatchObject({ reasonCode: 'principal-unavailable' });

            expect(f.roleCount()).toBe(0);
            expect(f.audit().map(e => e.reasonCode)).toEqual([
                'invalid-command',
                'invalid-command',
                'invalid-command',
                'scope-unavailable',
                'scope-unavailable',
                'scope-unavailable',
                'scope-unavailable',
                'principal-unavailable',
                'principal-unavailable',
            ]);
            expect(f.audit().every(e => e.action === 'authorization.role.assignment_creation_denied')).toBe(true);
        });
    });

    it('reuses a role that kept the frozen set even with extra rules, and refuses one that lost part of it', () => {
        withFixture(f => {
            const sql = f.writer.connectionForInfrastructure;
            const ownerScope = { kind: 'customer', customerId: ALPHA } as const;
            const roleId = '018f47a2-7b3c-7def-8abc-00000000c001';

            f.runtime.runInTransaction(tx =>
                tx.roles.createRole({
                    roleId,
                    name: CUSTOMER_IAM_ADMIN_ROLE_NAME,
                    scope: ownerScope,
                    permissionIds: CUSTOMER_IAM_ADMIN_PERMISSION_IDS.slice(1),
                    deniedPermissionIds: [],
                    createdAtMs: 1,
                })
            );

            expect(f.provision(FIRST_ADMIN)).toMatchObject({ status: 'denied', reasonCode: 'role-conflict' });
            expect(f.runtime.runInTransaction(tx => tx.roles.hasUserRoleAssignment(FIRST_ADMIN, roleId))).toBe(false);
            expect(f.audit().at(-1)).toMatchObject({
                action: 'authorization.role.assignment_creation_denied',
                reasonCode: 'role-conflict',
                subject: { type: 'role-assignment', id: roleId },
            });

            f.runtime.runInTransaction(tx => {
                tx.roles.addRolePermission({
                    roleId,
                    permissionId: CUSTOMER_IAM_ADMIN_PERMISSION_IDS[0]!,
                    effect: 'allow',
                    updatedAtMs: 2,
                });
                tx.roles.addRolePermission({ roleId, permissionId: 'crm:contact.read', effect: 'allow', updatedAtMs: 2 });
            });

            expect(f.provision(FIRST_ADMIN)).toMatchObject({ status: 'completed', value: { roleId, roleCreated: false } });
            expect(sql.prepare('SELECT count(*) AS count FROM roles').get()).toEqual({ count: 1 });
        });
    });

    it('commits the role, its rules, the assignment and every audit event together, or nothing', () => {
        withFixture(f => {
            f.writer.connectionForInfrastructure.exec(`
                CREATE TRIGGER reject_test_outbox_insert BEFORE INSERT ON outbox_events
                BEGIN SELECT RAISE(ABORT, 'test outbox unavailable'); END;
            `);

            expect(() => f.provision(FIRST_ADMIN)).toThrow('test outbox unavailable');
            expect(f.roleCount()).toBe(0);
            expect(
                (f.writer.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM user_role_assignments').get() as {
                    count: number;
                }).count
            ).toBe(0);
        });
    });
});

type Fixture = ReturnType<typeof createFixture>;

const createFixture = (runtime: SqliteApplicationRuntime, writer: SqliteUnitOfWorkAdapter<undefined>) => {
    let nowMs = NOW_MS;
    let counter = 0;
    const uuidV7 = {
        generate: () => parseUuidV7(`018f47a2-7b3c-7def-8abc-${(++counter).toString(16).padStart(12, '0')}`),
    };
    const clock = { now: () => parseUnixTimestampSeconds(nowMs / 1_000) };
    const auditEvents = new CatalogRoleManagementAuditEventFactoryAdapter(uuidV7);
    const service = new ProvisionCustomerIamAdminService(runtime, clock, uuidV7, auditEvents, 0);
    const operator = principal(OPERATOR_ID, OPERATOR_SESSION);
    const plainUser = principal(PLAIN_USER_ID, PLAIN_SESSION);
    const authorizer = new AuthorizeCustomerOperationService(
        {
            verifyCustomerAccessToken: async (token: string) =>
                token === 'first-admin'
                    ? {
                          userId: FIRST_ADMIN,
                          sessionId: parseUuidV7(FIRST_ADMIN_SESSION),
                          customerId: ALPHA,
                          userSecurityEpoch: 0,
                          issuedAtSeconds: parseUnixTimestampSeconds(990),
                          notBeforeSeconds: parseUnixTimestampSeconds(990),
                          expiresAtSeconds: parseUnixTimestampSeconds(1_100),
                      }
                    : undefined,
        } as never,
        runtime,
        clock,
        0
    );

    return {
        runtime,
        writer,
        operator,
        plainUser,
        authorizer,
        // An explicitly passed `undefined` operator must stay undefined, so no default parameter here.
        provisionFrom: (origin: unknown, userId: string) =>
            service.provision({ customerId: ALPHA, userId, authenticatedOperator: operator, origin: origin as 'http' }),
        provision: (userId: string, customerId: string = ALPHA, ...caller: readonly unknown[]) =>
            service.provision({ customerId, userId, authenticatedOperator: caller.length === 0 ? operator : caller[0] }),
        audit: (): readonly Record<string, unknown>[] =>
            (
                writer.connectionForInfrastructure
                    .prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, rowid')
                    .all() as readonly { payload_json: string }[]
            ).map(row => JSON.parse(row.payload_json) as Record<string, unknown>),
        setNowMs: (value: number) => {
            nowMs = value;
        },
        roleCount: () =>
            (writer.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM roles').get() as { count: number }).count,
    };
};

const withFixture = <T>(run: (fixture: Fixture) => T): T => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-provision-admin-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const writer = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);
    let isAsync = false;

    try {
        seed(writer);
        const result = run(createFixture(runtime, writer));

        if (result instanceof Promise) {
            isAsync = true;

            return result.finally(() => cleanup(writer, runtime, directory)) as T;
        }

        return result;
    } finally {
        if (!isAsync) {
            cleanup(writer, runtime, directory);
        }
    }
};

const cleanup = (writer: SqliteUnitOfWorkAdapter<undefined>, runtime: SqliteApplicationRuntime, directory: string): void => {
    writer.close();
    runtime.onApplicationShutdown();
    rmSync(directory, { recursive: true, force: true });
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

const seed = (writer: SqliteUnitOfWorkAdapter<undefined>): void => {
    const db = writer.connectionForInfrastructure;
    const customer = db.prepare(
        'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, 1, 1)'
    );
    customer.run(ALPHA, 'Alpha', 'active');
    customer.run(BETA, 'Beta', 'active');
    customer.run(SUSPENDED, 'Suspended', 'suspended');

    for (const [userId, status] of [
        [OPERATOR_ID, 'active'],
        [PLAIN_USER_ID, 'active'],
        [FIRST_ADMIN, 'active'],
        [SECOND_ADMIN, 'active'],
        ['outsider', 'active'],
        ['suspended-user', 'suspended'],
    ] as const) {
        db.prepare('INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, ?, 0, 1, 1)').run(
            userId,
            status
        );
    }

    db.prepare("INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms) VALUES (?, 'active', 1, NULL)").run(
        OPERATOR_ID
    );

    for (const userId of [OPERATOR_ID, PLAIN_USER_ID, FIRST_ADMIN, SECOND_ADMIN, 'suspended-user']) {
        db.prepare(
            "INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, 'active', 1, 1)"
        ).run(userId, ALPHA);
    }

    for (const [userId, sessionId] of [
        [OPERATOR_ID, OPERATOR_SESSION],
        [PLAIN_USER_ID, PLAIN_SESSION],
        [FIRST_ADMIN, FIRST_ADMIN_SESSION],
    ] as const) {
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
};
