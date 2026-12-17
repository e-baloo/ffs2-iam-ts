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
import { CatalogMembershipAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogMembershipAuditEventFactoryAdapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import {
    CUSTOMER_IAM_ADMIN_PERMISSION_IDS,
    CUSTOMER_IAM_ADMIN_ROLE_NAME,
} from '../../domain/authorization/IamAdministrativePermissions';
import { parseUnixTimestampSeconds } from '../../domain/durations/Duration';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import { SetMembershipStatusService } from './SetMembershipStatusService';

const ALPHA = parseCustomerId('1000000001');
const BETA = parseCustomerId('1000000002');
const ADMIN_ROLE = 'role-alpha-admin';
const SALES_ROLE = 'role-alpha-sales';

describe('SetMembershipStatusService', () => {
    it('suspends a member, revokes only their sessions in this customer, and audits each step as that administrator', () => {
        withFixture(f => {
            expect(f.set('admin-a', 'member', 'suspended')).toEqual({ status: 'completed', value: 'changed' });
            expect(f.membershipStatus('member', ALPHA)).toBe('suspended');

            // Both Alpha sessions are revoked; the same User's Beta session and the global epoch are untouched.
            expect(f.sessions('member', ALPHA).map(s => s.revoked)).toEqual([true, true]);
            expect(f.sessions('member', BETA).map(s => s.revoked)).toEqual([false]);
            expect(f.sessions('other', ALPHA).map(s => s.revoked)).toEqual([false]);
            expect(f.userEpoch('member')).toBe(0);

            expect(f.audit().map(e => [e.action, e.reasonCode, (e.actor as { id: string }).id, e.subject])).toEqual([
                ['membership.customer.suspended', 'completed', 'admin-a', { type: 'customer-membership', id: `member:${ALPHA}` }],
                // The existing session event names the User, never a session id (redaction contract).
                ['session.customer.revoked', 'completed', 'admin-a', { type: 'customer-session', id: 'member' }],
                ['session.customer.revoked', 'completed', 'admin-a', { type: 'customer-session', id: 'member' }],
            ]);
            expect(f.audit().every(e => (e.scope as { customerId: string }).customerId === ALPHA)).toBe(true);
        });
    });

    it('reactivates a member without reviving revoked sessions', () => {
        withFixture(f => {
            f.set('admin-a', 'member', 'suspended');
            const events = f.audit().length;

            expect(f.set('admin-a', 'member', 'active')).toEqual({ status: 'completed', value: 'changed' });
            expect(f.membershipStatus('member', ALPHA)).toBe('active');
            expect(f.sessions('member', ALPHA).map(s => s.revoked)).toEqual([true, true]);
            expect(f.audit().slice(events).map(e => [e.action, e.reasonCode])).toEqual([['membership.customer.reactivated', 'completed']]);
        });
    });

    it('is idempotent: a member already in the requested status is unchanged, with no write, revocation or event', () => {
        withFixture(f => {
            expect(f.set('admin-a', 'member', 'active')).toEqual({ status: 'completed', value: 'unchanged' });
            f.set('admin-a', 'member', 'suspended');
            const events = f.audit().length;

            expect(f.set('admin-a', 'member', 'suspended')).toEqual({ status: 'completed', value: 'unchanged' });
            expect(f.audit()).toHaveLength(events);
        });
    });

    it('answers membership-not-found for an unknown User and for one who only belongs to another customer', () => {
        withFixture(f => {
            for (const userId of ['ghost', 'beta-only']) {
                expect(f.set('admin-a', userId, 'suspended')).toMatchObject({ status: 'denied', reasonCode: 'membership-not-found' });
            }

            expect(f.membershipStatus('beta-only', BETA)).toBe('active');
            expect(f.audit().map(e => [e.action, e.reasonCode])).toEqual([
                ['membership.customer.status_change_denied', 'membership-not-found'],
                ['membership.customer.status_change_denied', 'membership-not-found'],
            ]);
        });
    });

    it('refuses to suspend the last active administrator, changing and revoking nothing', () => {
        withFixture(f => {
            // Admin A suspends themselves while B is still active; then B is the last one.
            expect(f.set('admin-a', 'admin-a', 'suspended')).toMatchObject({ status: 'completed' });
            const events = f.audit().length;

            expect(f.set('admin-b', 'admin-b', 'suspended')).toMatchObject({ status: 'denied', reasonCode: 'last-administrator' });
            expect(f.membershipStatus('admin-b', ALPHA)).toBe('active');
            expect(f.sessions('admin-b', ALPHA).map(s => s.revoked)).toEqual([false]);
            expect(f.audit().slice(events)).toMatchObject([
                {
                    action: 'membership.customer.status_change_denied',
                    reasonCode: 'last-administrator',
                    actor: { kind: 'user', id: 'admin-b' },
                    subject: { type: 'customer-membership', id: `admin-b:${ALPHA}` },
                },
            ]);

            // Reactivating the other administrator lifts the protection again.
            expect(f.set('admin-b', 'admin-a', 'active')).toMatchObject({ status: 'completed' });
            expect(f.set('admin-b', 'admin-b', 'suspended')).toMatchObject({ status: 'completed' });
        });
    });

    it('stops two administrators from suspending each other: the second suspension sees the first', () => {
        withFixture(f => {
            expect(f.set('admin-a', 'admin-b', 'suspended')).toMatchObject({ status: 'completed' });
            expect(f.set('admin-b', 'admin-a', 'suspended')).toMatchObject({ status: 'denied', reasonCode: 'last-administrator' });
            expect(f.membershipStatus('admin-a', ALPHA)).toBe('active');
        });
    });

    it('applies the rule only to administrators, and counts only holders who are active Users and active members', () => {
        withFixture(f => {
            // Suspending an ordinary member is never refused, even when they hold the only assignment of a role.
            expect(f.set('admin-a', 'member', 'suspended')).toMatchObject({ status: 'completed' });

            // A holder who is already inactive does not count, so it cannot protect the last active one...
            expect(f.set('admin-a', 'admin-b', 'suspended')).toMatchObject({ status: 'completed' });
            expect(f.set('admin-a', 'admin-a', 'suspended')).toMatchObject({ reasonCode: 'last-administrator' });
            // ...and suspending that inactive holder again is just unchanged.
            expect(f.set('admin-a', 'admin-b', 'suspended')).toMatchObject({ value: 'unchanged' });
        });
    });

    it('commits the status, the revocations and every audit event together, or nothing', () => {
        withFixture(f => {
            f.writer.connectionForInfrastructure.exec(`
                CREATE TRIGGER reject_test_outbox_insert BEFORE INSERT ON outbox_events
                BEGIN SELECT RAISE(ABORT, 'test outbox unavailable'); END;
            `);

            expect(() => f.set('admin-a', 'member', 'suspended')).toThrow('test outbox unavailable');
            expect(f.membershipStatus('member', ALPHA)).toBe('active');
            expect(f.sessions('member', ALPHA).map(s => s.revoked)).toEqual([false, false]);
        });
    });

    it('rejects a malformed command or an invalid customer before any transaction', () => {
        withFixture(f => {
            const context = { origin: 'http', actor: { kind: 'user', id: 'admin-a' } } as const;

            expect(() => f.service.execute({ customerId: ALPHA, userId: '', status: 'suspended', auditContext: context })).toThrow(TypeError);
            expect(() => f.service.execute({ customerId: ALPHA, userId: 'member', status: 'deleted' as never, auditContext: context })).toThrow(TypeError);
            expect(() => f.service.execute({ customerId: 'nope', userId: 'member', status: 'suspended', auditContext: context })).toThrow();
            expect(f.membershipStatus('member', ALPHA)).toBe('active');
            expect(f.audit()).toEqual([]);
        });
    });
});

type Fixture = ReturnType<typeof createFixture>;

const createFixture = (runtime: SqliteApplicationRuntime, writer: SqliteUnitOfWorkAdapter<undefined>) => {
    let counter = 0;
    const uuidV7 = {
        generate: () => parseUuidV7(`018f47a2-7b3c-7def-8abc-${(++counter).toString(16).padStart(12, '0')}`),
    };
    const clock = { now: () => parseUnixTimestampSeconds(1_000) };
    const service = new SetMembershipStatusService(
        runtime,
        clock,
        new CatalogMembershipAuditEventFactoryAdapter(uuidV7),
        new CatalogCustomerSessionAuditEventFactoryAdapter(uuidV7)
    );
    const db = writer.connectionForInfrastructure;

    return {
        runtime,
        writer,
        service,
        set: (actor: string, userId: string, status: 'active' | 'suspended') =>
            service.execute({
                customerId: ALPHA,
                userId,
                status,
                auditContext: { origin: 'http', actor: { kind: 'user', id: actor } },
            }),
        membershipStatus: (userId: string, customerId: string) =>
            (db.prepare('SELECT status FROM customer_memberships WHERE user_id = ? AND customer_id = ?').get(userId, customerId) as { status: string }).status,
        sessions: (userId: string, customerId: string) =>
            (
                db
                    .prepare('SELECT revoked_at_ms FROM sessions WHERE user_id = ? AND customer_id = ? ORDER BY session_id')
                    .all(userId, customerId) as readonly { revoked_at_ms: number | null }[]
            ).map(row => ({ revoked: row.revoked_at_ms !== null })),
        userEpoch: (userId: string) =>
            (db.prepare('SELECT security_epoch FROM users WHERE user_id = ?').get(userId) as { security_epoch: number }).security_epoch,
        audit: (): readonly Record<string, unknown>[] =>
            (
                db.prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, rowid').all() as readonly {
                    payload_json: string;
                }[]
            ).map(row => JSON.parse(row.payload_json) as Record<string, unknown>),
    };
};

const withFixture = (run: (fixture: Fixture) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-membership-status-'));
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

const seed = (writer: SqliteUnitOfWorkAdapter<undefined>, runtime: SqliteApplicationRuntime): void => {
    const db = writer.connectionForInfrastructure;
    const customer = db.prepare(
        'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, 1, 1)'
    );
    customer.run(ALPHA, 'Alpha', 'active');
    customer.run(BETA, 'Beta', 'active');

    for (const userId of ['admin-a', 'admin-b', 'member', 'other', 'beta-only']) {
        db.prepare("INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, 'active', 0, 1, 1)").run(userId);
    }

    const membership = db.prepare(
        "INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, 'active', 1, 1)"
    );

    for (const userId of ['admin-a', 'admin-b', 'member', 'other']) {
        membership.run(userId, ALPHA);
    }

    membership.run('member', BETA);
    membership.run('beta-only', BETA);

    // [session id suffix, user, customer]: the member has two Alpha sessions and one Beta session.
    let index = 0;

    for (const [userId, customerId] of [
        ['admin-a', ALPHA],
        ['admin-b', ALPHA],
        ['member', ALPHA],
        ['member', ALPHA],
        ['member', BETA],
        ['other', ALPHA],
    ] as const) {
        index += 1;
        const sessionId = `018f47a2-7b3c-7def-8abc-00000000c${index.toString().padStart(3, '0')}`;

        db.prepare(`
            INSERT INTO sessions (
                session_id, user_id, customer_id, user_security_epoch, created_at_ms, last_activity_at_ms,
                idle_timeout_ms, idle_expires_at_ms, absolute_expires_at_ms, revoked_at_ms, version, authentication_connection_id
            ) VALUES (?, ?, ?, 0, 100000, 100000, 1800000, 1900000, 2000000, NULL, 0, 'test-connection')
        `).run(sessionId, userId, customerId);
    }

    runtime.runInTransaction(tx => {
        const customerScope = { kind: 'customer', customerId: ALPHA } as const;

        tx.roles.createRole({
            roleId: ADMIN_ROLE,
            name: CUSTOMER_IAM_ADMIN_ROLE_NAME,
            scope: customerScope,
            permissionIds: CUSTOMER_IAM_ADMIN_PERMISSION_IDS,
            deniedPermissionIds: [],
            createdAtMs: 1,
        });
        tx.roles.createRole({ roleId: SALES_ROLE, name: 'Sales', scope: customerScope, permissionIds: [], deniedPermissionIds: [], createdAtMs: 1 });

        for (const userId of ['admin-a', 'admin-b']) {
            tx.roles.assignRoleToUser({ userId, roleId: ADMIN_ROLE, scope: customerScope, createdAtMs: 1 });
        }

        tx.roles.assignRoleToUser({ userId: 'member', roleId: SALES_ROLE, scope: customerScope, createdAtMs: 1 });
    });
};
