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
import { CatalogOperatorSessionAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogOperatorSessionAuditEventFactoryAdapter';
import { CatalogUserIdentityAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogUserIdentityAuditEventFactoryAdapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import type { AuthenticatedCustomerPrincipal } from '../authentication/AuthenticateCustomerAccessTokenService';
import {
    CUSTOMER_IAM_ADMIN_PERMISSION_IDS,
    CUSTOMER_IAM_ADMIN_ROLE_NAME,
} from '../../domain/authorization/IamAdministrativePermissions';
import { parseUnixTimestampSeconds } from '../../domain/durations/Duration';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import { ManageUserStatusService } from './ManageUserStatusService';

const ALPHA = parseCustomerId('1000000001');
const BETA = parseCustomerId('1000000002');
const NOW_MS = 1_000_000;
const SESSIONS = {
    'operator-1': '018f47a2-7b3c-7def-8abc-00000000b001',
    'operator-2': '018f47a2-7b3c-7def-8abc-00000000b002',
    plain: '018f47a2-7b3c-7def-8abc-00000000b003',
} as const;

describe('ManageUserStatusService', () => {
    it('suspends a User globally: epoch advanced, every session revoked, status set, all audited as the operator', () => {
        withFixture(f => {
            expect(f.suspend('victim')).toEqual({ status: 'completed', value: { userId: 'victim', outcome: 'changed' } });

            expect(f.status('victim')).toBe('suspended');
            expect(f.epoch('victim')).toBe(1);
            expect(f.sessions('victim').map(s => [s.customer, s.revoked])).toEqual([
                [ALPHA, true],
                [ALPHA, true],
                [BETA, true],
            ]);
            expect(f.sessions('bystander').map(s => s.revoked)).toEqual([false]);
            expect(f.status('bystander')).toBe('active');

            expect(f.audit().map(e => [e.action, e.reasonCode, e.actor, e.subject, e.scope])).toEqual([
                ['user.identity.suspended', 'completed', { kind: 'platform-operator', id: 'operator-1' }, { type: 'user', id: 'victim' }, undefined],
                ['session.customer.revoked', 'completed', { kind: 'platform-operator', id: 'operator-1' }, { type: 'customer-session', id: 'victim' }, { customerId: ALPHA }],
                ['session.customer.revoked', 'completed', { kind: 'platform-operator', id: 'operator-1' }, { type: 'customer-session', id: 'victim' }, { customerId: ALPHA }],
                ['session.customer.revoked', 'completed', { kind: 'platform-operator', id: 'operator-1' }, { type: 'customer-session', id: 'victim' }, { customerId: BETA }],
            ]);
            expect(f.audit().every(e => e.origin === 'internal')).toBe(true);
        });
    });

    it('also revokes the global operator sessions of a suspended User, audited at platform scope without a customer', () => {
        withFixture(f => {
            const db = f.writer.connectionForInfrastructure;
            const operatorSession = db.prepare(`
                INSERT INTO operator_sessions (
                    session_id, user_id, user_security_epoch, created_at_ms, last_activity_at_ms, idle_timeout_ms,
                    idle_expires_at_ms, absolute_expires_at_ms, authentication_connection_id, proof_version, proof_method,
                    proof_user_verified, authenticated_at_ms, timestamp_precision_ms
                ) VALUES (?, ?, 0, 100000, 100000, 1800000, 1900000, 2000000, 'operator-connection', 1, 'webauthn', 1, 900000, 1000)
            `);
            operatorSession.run('operator-session-victim-1', 'victim');
            operatorSession.run('operator-session-victim-2', 'victim');
            operatorSession.run('operator-session-bystander', 'bystander');
            db.prepare(
                "INSERT INTO operator_refresh_families (family_id, session_id, created_at_ms, absolute_expires_at_ms) VALUES ('family-victim-1', 'operator-session-victim-1', 100000, 2000000)"
            ).run();

            expect(f.suspend('victim')).toMatchObject({ status: 'completed' });

            const revoked = (userId: string) =>
                (db.prepare('SELECT revoked_at_ms FROM operator_sessions WHERE user_id = ? ORDER BY session_id').all(userId) as readonly {
                    revoked_at_ms: number | null;
                }[]).map(row => row.revoked_at_ms !== null);

            expect(revoked('victim')).toEqual([true, true]);
            expect(revoked('bystander')).toEqual([false]);
            expect(
                (db.prepare('SELECT revoked_at_ms FROM operator_refresh_families').get() as { revoked_at_ms: number | null }).revoked_at_ms
            ).not.toBeNull();
            expect(
                f
                    .audit()
                    .filter(e => e.action === 'session.operator.revoked')
                    .map(e => [e.reasonCode, e.actor, e.subject, e.scope])
            ).toEqual([
                ['completed', { kind: 'platform-operator', id: 'operator-1' }, { type: 'operator-session', id: 'victim' }, { kind: 'platform' }],
                ['completed', { kind: 'platform-operator', id: 'operator-1' }, { type: 'operator-session', id: 'victim' }, { kind: 'platform' }],
            ]);
        });
    });

    it('lets an operator act through a global operator session, re-derived from that session and not from any customer', () => {
        withFixture(f => {
            const db = f.writer.connectionForInfrastructure;
            const sessionId = '018f47a2-7b3c-7def-8abc-00000000d001';
            db.prepare(`
                INSERT INTO operator_sessions (
                    session_id, user_id, user_security_epoch, created_at_ms, last_activity_at_ms, idle_timeout_ms,
                    idle_expires_at_ms, absolute_expires_at_ms, authentication_connection_id, proof_version, proof_method,
                    proof_user_verified, authenticated_at_ms, timestamp_precision_ms
                ) VALUES (?, 'operator-2', 0, 100000, 100000, 1800000, 1900000, 2000000, 'test-connection', 1, 'webauthn', 1, 900000, 1000)
            `).run(sessionId);
            // No customer membership is needed or used: drop the operator's customer sessions entirely.
            db.prepare("UPDATE sessions SET revoked_at_ms = 150000 WHERE user_id = 'operator-2'").run();
            const globalOperator = Object.freeze({
                kind: 'operator-session' as const,
                userId: 'operator-2',
                sessionId: parseUuidV7(sessionId),
                userSecurityEpoch: 0,
                accessTokenExpiresAtMs: 1_500_000,
                sessionVersion: 0,
                authenticationConnectionId: 'test-connection',
                authenticationEvidence: Object.freeze({
                    proof: Object.freeze({ version: 1, method: 'webauthn', uv: true, authenticated_at_ms: 900_000 }),
                    timestampPrecisionMs: 1_000,
                }),
            });

            expect(f.suspend('victim', globalOperator)).toMatchObject({ status: 'completed', value: { outcome: 'changed' } });
            expect(f.audit()[0]).toMatchObject({ action: 'user.identity.suspended', actor: { kind: 'platform-operator', id: 'operator-2' } });

            // Stale proof, a stale session version, a revoked session and a customer smuggled in are all refused.
            const refused = (principal: unknown) => f.reactivate('victim', principal);
            f.setNowMs(1_300_000);
            expect(refused(globalOperator)).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            f.setNowMs(NOW_MS);
            expect(refused({ ...globalOperator, sessionVersion: 7 })).toMatchObject({ status: 'denied' });
            expect(refused({ ...globalOperator, customerId: ALPHA })).toMatchObject({ status: 'denied' });
            expect(refused({ ...globalOperator, authenticationConnectionId: null })).toMatchObject({ status: 'denied' });
            expect(refused({ ...globalOperator, kind: 'other' })).toMatchObject({ status: 'denied' });
            db.prepare('UPDATE operator_sessions SET revoked_at_ms = 400000').run();
            expect(refused(globalOperator)).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            expect(f.status('victim')).toBe('suspended');
        });
    });

    it('records the origin of the call: http only when the route says so, internal otherwise, for success and denial', () => {
        withFixture(f => {
            expect(f.suspendFrom('http', 'victim').status).toBe('completed');
            expect(f.audit().map(e => e.origin)).toEqual(['http', 'http', 'http', 'http']);

            const before = f.audit().length;

            expect(f.suspendFrom('http', 'ghost')).toMatchObject({ status: 'denied', reasonCode: 'user-not-found' });
            expect(f.suspendFrom('whatever', 'ghost')).toMatchObject({ status: 'denied' });
            expect(f.audit().slice(before).map(e => e.origin)).toEqual(['http', 'internal']);
        });
    });

    it('reactivates a suspended User without reviving revoked sessions or touching the epoch', () => {
        withFixture(f => {
            f.suspend('victim');
            const events = f.audit().length;

            expect(f.reactivate('victim')).toEqual({ status: 'completed', value: { userId: 'victim', outcome: 'changed' } });
            expect(f.status('victim')).toBe('active');
            expect(f.epoch('victim')).toBe(1);
            expect(f.sessions('victim').every(s => s.revoked)).toBe(true);
            expect(f.audit().slice(events)).toMatchObject([
                { action: 'user.identity.reactivated', reasonCode: 'completed', actor: { kind: 'platform-operator', id: 'operator-1' }, subject: { type: 'user', id: 'victim' } },
            ]);
        });
    });

    it('is idempotent: a User already in the requested status is unchanged, with no write, revocation or event', () => {
        withFixture(f => {
            expect(f.reactivate('victim')).toEqual({ status: 'completed', value: { userId: 'victim', outcome: 'unchanged' } });
            f.suspend('victim');
            const events = f.audit().length;

            expect(f.suspend('victim')).toEqual({ status: 'completed', value: { userId: 'victim', outcome: 'unchanged' } });
            expect(f.epoch('victim')).toBe(1); // not advanced a second time
            expect(f.audit()).toHaveLength(events);
        });
    });

    it('refuses to suspend the last usable platform operator, and an operator who is not usable cannot act', () => {
        withFixture(f => {
            // Operator 1 suspends operator 2 while remaining usable themselves...
            expect(f.suspend('operator-2')).toMatchObject({ status: 'completed' });
            const events = f.audit().length;

            // ...so they are now the last one: nobody, including themselves, can suspend them.
            expect(f.suspend('operator-1')).toMatchObject({ status: 'denied', reasonCode: 'last-platform-operator' });
            expect(f.status('operator-1')).toBe('active');
            expect(f.sessions('operator-1').map(s => s.revoked)).toEqual([false]);
            expect(f.audit().slice(events)).toMatchObject([
                {
                    action: 'user.identity.status_change_denied',
                    reasonCode: 'last-platform-operator',
                    actor: { kind: 'platform-operator', id: 'operator-1' },
                    subject: { type: 'user', id: 'operator-1' },
                },
            ]);

            // The suspended operator can no longer act, so two operators cannot suspend each other.
            expect(f.suspend('operator-1', f.operators['operator-2'])).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            expect(f.status('operator-1')).toBe('active');

            // Reactivating the other operator lifts the protection.
            expect(f.reactivate('operator-2')).toMatchObject({ status: 'completed' });
            expect(f.suspend('operator-1', f.operators['operator-2'])).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' }); // their sessions stay revoked
            expect(f.suspend('operator-2')).toMatchObject({ status: 'completed' });
        });
    });

    it('lets an operator suspend the last administrator of a customer (documented controlled-recovery exception)', () => {
        withFixture(f => {
            expect(f.suspend('only-admin')).toMatchObject({ status: 'completed' });
            expect(
                f.runtime.runInTransaction(tx =>
                    tx.roles.countActiveUserRoleHolders({ roleId: 'role-alpha-admin', customerId: ALPHA, excludingUserId: 'nobody' })
                )
            ).toBe(0);
        });
    });

    it('requires an active platform operator with strictly fresh proof and mutates nothing otherwise', () => {
        withFixture(f => {
            expect(f.suspend('victim', f.plainUser)).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            expect(f.suspend('victim', undefined)).toMatchObject({ reasonCode: 'actor-not-authorized' });
            expect(f.suspend('victim', { ...f.operators['operator-1'], userId: 'ghost' })).toMatchObject({ reasonCode: 'actor-not-authorized' });
            f.setNowMs(1_200_000); // proof authenticated at 900 000 ms is exactly PT5M old: strictly stale
            expect(f.suspend('victim')).toMatchObject({ reasonCode: 'actor-not-authorized' });
            expect(f.reactivate('victim')).toMatchObject({ reasonCode: 'actor-not-authorized' });

            expect(f.status('victim')).toBe('active');
            expect(f.epoch('victim')).toBe(0);
            expect(f.audit().every(e => e.action === 'user.identity.status_change_denied' && e.reasonCode === 'actor-not-authorized')).toBe(true);
            expect(f.audit().every(e => !('subject' in e))).toBe(true); // nothing attempted is recorded
        });
    });

    it('answers user-not-found, user-unavailable for a deleted User, and invalid-command, changing nothing', () => {
        withFixture(f => {
            expect(f.suspend('ghost')).toMatchObject({ reasonCode: 'user-not-found' });
            expect(f.reactivate('ghost')).toMatchObject({ reasonCode: 'user-not-found' });
            expect(f.suspend('deleted-user')).toMatchObject({ reasonCode: 'user-unavailable' });
            expect(f.reactivate('deleted-user')).toMatchObject({ reasonCode: 'user-unavailable' });
            expect(f.suspend('')).toMatchObject({ reasonCode: 'invalid-command' });
            expect(f.suspend('x'.repeat(129))).toMatchObject({ reasonCode: 'invalid-command' });

            expect(f.status('deleted-user')).toBe('deleted');
            expect(f.audit().map(e => [e.reasonCode, (e.subject as { id: string } | undefined)?.id])).toEqual([
                ['user-not-found', undefined],
                ['user-not-found', undefined],
                ['user-unavailable', 'deleted-user'],
                ['user-unavailable', 'deleted-user'],
                ['invalid-command', undefined],
                ['invalid-command', undefined],
            ]);
        });
    });

    it('commits status, epoch, revocations and every audit event together, or nothing', () => {
        withFixture(f => {
            f.writer.connectionForInfrastructure.exec(`
                CREATE TRIGGER reject_test_outbox_insert BEFORE INSERT ON outbox_events
                BEGIN SELECT RAISE(ABORT, 'test outbox unavailable'); END;
            `);

            expect(() => f.suspend('victim')).toThrow('test outbox unavailable');
            expect(f.status('victim')).toBe('active');
            expect(f.epoch('victim')).toBe(0);
            expect(f.sessions('victim').every(s => !s.revoked)).toBe(true);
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
    const service = new ManageUserStatusService(
        runtime,
        clock,
        new CatalogUserIdentityAuditEventFactoryAdapter(uuidV7),
        new CatalogCustomerSessionAuditEventFactoryAdapter(uuidV7),
        new CatalogOperatorSessionAuditEventFactoryAdapter(uuidV7),
        0
    );
    const operators = {
        'operator-1': principal('operator-1', SESSIONS['operator-1']),
        'operator-2': principal('operator-2', SESSIONS['operator-2']),
    };
    const db = writer.connectionForInfrastructure;

    return {
        runtime,
        writer,
        operators,
        plainUser: principal('plain', SESSIONS.plain),
        // An explicitly passed `undefined` caller must stay undefined, so no default parameter here.
        suspendFrom: (origin: unknown, userId: string) =>
            service.suspendUser({ userId, authenticatedOperator: operators['operator-1'], origin: origin as 'http' }),
        suspend: (userId: string, ...caller: readonly unknown[]) =>
            service.suspendUser({ userId, authenticatedOperator: caller.length === 0 ? operators['operator-1'] : caller[0] }),
        reactivate: (userId: string, ...caller: readonly unknown[]) =>
            service.reactivateUser({ userId, authenticatedOperator: caller.length === 0 ? operators['operator-1'] : caller[0] }),
        setNowMs: (value: number) => {
            nowMs = value;
        },
        status: (userId: string) => (db.prepare('SELECT status FROM users WHERE user_id = ?').get(userId) as { status: string }).status,
        epoch: (userId: string) =>
            (db.prepare('SELECT security_epoch FROM users WHERE user_id = ?').get(userId) as { security_epoch: number }).security_epoch,
        sessions: (userId: string) =>
            (
                db
                    .prepare('SELECT customer_id, revoked_at_ms FROM sessions WHERE user_id = ? ORDER BY customer_id, session_id')
                    .all(userId) as readonly { customer_id: string; revoked_at_ms: number | null }[]
            ).map(row => ({ customer: row.customer_id, revoked: row.revoked_at_ms !== null })),
        audit: (): readonly Record<string, unknown>[] =>
            (
                db.prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, rowid').all() as readonly {
                    payload_json: string;
                }[]
            ).map(row => JSON.parse(row.payload_json) as Record<string, unknown>),
    };
};

const withFixture = (run: (fixture: Fixture) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-user-status-'));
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
        'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, 1, 1)'
    );
    customer.run(ALPHA, 'Alpha', 'active');
    customer.run(BETA, 'Beta', 'active');

    for (const [userId, status] of [
        ['operator-1', 'active'],
        ['operator-2', 'active'],
        ['plain', 'active'],
        ['victim', 'active'],
        ['bystander', 'active'],
        ['only-admin', 'active'],
        ['deleted-user', 'deleted'],
    ] as const) {
        db.prepare('INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, ?, 0, 1, 1)').run(
            userId,
            status
        );
    }

    for (const operator of ['operator-1', 'operator-2']) {
        db.prepare("INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms) VALUES (?, 'active', 1, NULL)").run(operator);
    }

    const membership = db.prepare(
        "INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, 'active', 1, 1)"
    );

    for (const userId of ['operator-1', 'operator-2', 'plain', 'victim', 'bystander', 'only-admin']) {
        membership.run(userId, ALPHA);
    }

    membership.run('victim', BETA);

    const session = db.prepare(`
        INSERT INTO sessions (
            session_id, user_id, customer_id, user_security_epoch, created_at_ms, last_activity_at_ms,
            idle_timeout_ms, idle_expires_at_ms, absolute_expires_at_ms, revoked_at_ms, version, authentication_connection_id
        ) VALUES (?, ?, ?, 0, 100000, 100000, 1800000, 1900000, 2000000, NULL, 0, 'test-connection')
    `);
    const evidence = db.prepare(`
        INSERT INTO session_authentication_evidence (
            session_id, proof_version, proof_method, proof_user_verified, authenticated_at_ms, timestamp_precision_ms
        ) VALUES (?, 1, 'webauthn', 1, 900000, 1000)
    `);

    // The operators' and plain User's sessions carry the proof evidence the operator gate re-reads.
    for (const [userId, sessionId] of Object.entries(SESSIONS)) {
        const owner = userId === 'plain' ? 'plain' : userId;

        session.run(sessionId, owner, ALPHA);
        evidence.run(sessionId);
    }

    // [user, customer]: the victim has two Alpha sessions and one Beta session.
    let index = 0;

    for (const [userId, customerId] of [
        ['victim', ALPHA],
        ['victim', ALPHA],
        ['victim', BETA],
        ['bystander', ALPHA],
        ['only-admin', ALPHA],
    ] as const) {
        index += 1;
        session.run(`018f47a2-7b3c-7def-8abc-00000000c${index.toString().padStart(3, '0')}`, userId, customerId);
    }

    runtime.runInTransaction(tx => {
        const scope = { kind: 'customer', customerId: ALPHA } as const;

        tx.roles.createRole({
            roleId: 'role-alpha-admin',
            name: CUSTOMER_IAM_ADMIN_ROLE_NAME,
            scope,
            permissionIds: CUSTOMER_IAM_ADMIN_PERMISSION_IDS,
            deniedPermissionIds: [],
            createdAtMs: 1,
        });
        tx.roles.assignRoleToUser({ userId: 'only-admin', roleId: 'role-alpha-admin', scope, createdAtMs: 1 });
    });
};
