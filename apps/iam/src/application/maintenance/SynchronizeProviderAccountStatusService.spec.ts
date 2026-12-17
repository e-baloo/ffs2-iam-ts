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
import { parseUnixTimestampSeconds } from '../../domain/durations/Duration';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import type { ProviderAccountStatus } from '../ports/ProviderAccountStatusReaderPort';
import { SynchronizeProviderAccountStatusService } from './SynchronizeProviderAccountStatusService';

const ISSUER = 'https://idp.example/realms/ffs2';
const ALPHA = parseCustomerId('1000000001');
const BETA = parseCustomerId('1000000002');
const NOW_MS = 5_000_000;

describe('SynchronizeProviderAccountStatusService', () => {
    it('suspends only confirmed-disabled Users: epoch, every session and the audit trail, as the system actor', async () => {
        await withFixture(async f => {
            f.statuses.set('sub-victim', 'disabled');
            f.statuses.set('sub-bystander', 'enabled');

            expect(await f.service().runOnce()).toEqual({
                scanned: 5,
                disabled: 1,
                suspended: 1,
                deferred: 0,
                inconclusive: 3, // sub-gone, sub-unreachable and sub-operator have no answer (unavailable)
                stale: 0,
            });

            expect(f.status('victim')).toBe('suspended');
            expect(f.epoch('victim')).toBe(1);
            expect(f.sessions('victim')).toEqual([true, true]);
            expect(['bystander', 'gone', 'unreachable'].map(u => f.status(u))).toEqual(['active', 'active', 'active']);
            expect(f.sessions('bystander')).toEqual([false]);

            expect(f.audit().map(e => [e.action, e.reasonCode, e.actor, e.subject, e.scope, e.origin])).toEqual([
                ['user.identity.suspended', 'provider-account-disabled', { kind: 'system', id: 'keycloak-status-sync' }, { type: 'user', id: 'victim' }, undefined, 'internal'],
                ['session.customer.revoked', 'completed', { kind: 'system', id: 'keycloak-status-sync' }, { type: 'customer-session', id: 'victim' }, { customerId: ALPHA }, 'internal'],
                ['session.customer.revoked', 'completed', { kind: 'system', id: 'keycloak-status-sync' }, { type: 'customer-session', id: 'victim' }, { customerId: BETA }, 'internal'],
            ]);
        });
    });

    it('treats an unreadable, absent or throwing provider as no signal: nothing changes', async () => {
        await withFixture(async f => {
            f.statuses.set('sub-victim', 'unavailable');
            f.statuses.set('sub-bystander', 'not-found');
            f.throwFor.add('sub-gone');

            expect(await f.service().runOnce()).toMatchObject({ suspended: 0, disabled: 0, inconclusive: 5 });
            expect(['victim', 'bystander', 'gone', 'unreachable'].map(u => f.status(u))).toEqual(['active', 'active', 'active', 'active']);
            expect(f.audit()).toEqual([]);
        });
    });

    it('has no last-platform-operator exception: a disabled provider account is not a usable operator', async () => {
        await withFixture(async f => {
            f.statuses.set('sub-operator', 'disabled');

            expect(await f.service().runOnce()).toMatchObject({ suspended: 1 });
            expect(f.status('operator')).toBe('suspended');
            expect(f.audit()[0]).toMatchObject({ action: 'user.identity.suspended', subject: { type: 'user', id: 'operator' } });
        });
    });

    it('caps suspensions per cycle, reports the rest as deferred, and finishes them next cycle', async () => {
        await withFixture(async f => {
            for (const subject of ['sub-victim', 'sub-bystander', 'sub-gone']) {
                f.statuses.set(subject, 'disabled');
            }

            expect(await f.service(2).runOnce()).toMatchObject({ disabled: 3, suspended: 2, deferred: 1 });
            expect(['bystander', 'gone', 'victim'].map(u => f.status(u)).sort()).toEqual(['active', 'suspended', 'suspended']);

            expect(await f.service(2).runOnce()).toMatchObject({ scanned: 3, disabled: 1, suspended: 1, deferred: 0 });
            expect(['victim', 'bystander', 'gone'].map(u => f.status(u))).toEqual(['suspended', 'suspended', 'suspended']);
        });
    });

    it('drops a disabled answer when the User changed after the read (stale-result fencing)', async () => {
        await withFixture(async f => {
            f.statuses.set('sub-victim', 'disabled');
            f.statuses.set('sub-bystander', 'disabled');
            f.statuses.set('sub-gone', 'disabled');
            f.onRead = subject => {
                if (subject === 'sub-victim') {
                    // Epoch advanced concurrently (e.g. another security event).
                    f.db.prepare('UPDATE users SET security_epoch = security_epoch + 1 WHERE user_id = ?').run('victim');
                }

                if (subject === 'sub-bystander') {
                    // Identity unbound/rebound to someone else after the read.
                    f.db.prepare('DELETE FROM external_identities WHERE subject = ?').run('sub-bystander');
                }

                if (subject === 'sub-gone') {
                    // Already suspended by an operator in the meantime.
                    f.db.prepare("UPDATE users SET status = 'suspended' WHERE user_id = ?").run('gone');
                }
            };

            expect(await f.service().runOnce()).toMatchObject({ disabled: 3, suspended: 0, stale: 3 });
            expect(['victim', 'bystander'].map(u => f.status(u))).toEqual(['active', 'active']);
            expect(f.audit()).toEqual([]);
        });
    });

    it('never reads already blocked Users, other issuers, or reactivates anything when the provider re-enables', async () => {
        await withFixture(async f => {
            f.statuses.set('sub-victim', 'disabled');
            await f.service().runOnce();
            f.reads.length = 0;
            f.statuses.set('sub-victim', 'enabled');
            f.statuses.set('sub-foreign', 'disabled');

            expect(await f.service().runOnce()).toMatchObject({ suspended: 0 });
            expect(f.reads).not.toContain('sub-victim');
            expect(f.reads).not.toContain('sub-foreign');
            expect(f.status('victim')).toBe('suspended');
            expect(f.status('foreign')).toBe('active');
        });
    });

    it('pages through every active bound identity', async () => {
        await withFixture(async f => {
            for (let index = 0; index < 230; index += 1) {
                const userId = `bulk-${index.toString().padStart(4, '0')}`;

                f.db.prepare("INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, 'active', 0, 1, 1)").run(userId);
                f.db.prepare('INSERT INTO external_identities (issuer, subject, user_id, created_at_ms) VALUES (?, ?, ?, 1)').run(ISSUER, `sub-${userId}`, userId);
                f.statuses.set(`sub-${userId}`, 'enabled');
            }

            f.statuses.set('sub-bulk-0229', 'disabled');
            f.statuses.set('sub-victim', 'enabled');
            f.statuses.set('sub-bystander', 'enabled');
            f.statuses.set('sub-gone', 'enabled');
            f.statuses.set('sub-unreachable', 'enabled');
            f.statuses.set('sub-operator', 'enabled');

            expect(await f.service().runOnce()).toMatchObject({ scanned: 235, suspended: 1 });
            expect(f.status('bulk-0229')).toBe('suspended');
        });
    });

    it('commits a suspension atomically with its evidence, or not at all', async () => {
        await withFixture(async f => {
            f.statuses.set('sub-victim', 'disabled');
            f.db.exec(`
                CREATE TRIGGER reject_test_outbox_insert BEFORE INSERT ON outbox_events
                BEGIN SELECT RAISE(ABORT, 'test outbox unavailable'); END;
            `);

            await expect(f.service().runOnce()).rejects.toThrow('test outbox unavailable');
            expect(f.status('victim')).toBe('active');
            expect(f.epoch('victim')).toBe(0);
            expect(f.sessions('victim')).toEqual([false, false]);
        });
    });

    it('rejects an invalid per-cycle cap', async () => {
        await withFixture(async f => {
            expect(() => f.service(0)).toThrow(RangeError);
        });
    });
});

type Fixture = ReturnType<typeof createFixture>;

const createFixture = (runtime: SqliteApplicationRuntime, writer: SqliteUnitOfWorkAdapter<undefined>) => {
    let counter = 0;
    const uuidV7 = {
        generate: () => parseUuidV7(`018f47a2-7b3c-7def-8abc-${(++counter).toString(16).padStart(12, '0')}`),
    };
    const clock = { now: () => parseUnixTimestampSeconds(NOW_MS / 1_000) };
    const db = writer.connectionForInfrastructure;
    const statuses = new Map<string, ProviderAccountStatus>();
    const throwFor = new Set<string>();
    const reads: string[] = [];
    const state = { onRead: undefined as ((subject: string) => void) | undefined };
    const reader = {
        issuer: ISSUER,
        readAccountStatus: (subject: string): Promise<ProviderAccountStatus> => {
            reads.push(subject);
            state.onRead?.(subject);

            return throwFor.has(subject)
                ? Promise.reject(new Error('provider exploded'))
                : Promise.resolve(statuses.get(subject) ?? 'unavailable');
        },
    };

    return {
        db,
        statuses,
        throwFor,
        reads,
        set onRead(value: (subject: string) => void) {
            state.onRead = value;
        },
        service: (maxSuspensionsPerCycle = 20) =>
            new SynchronizeProviderAccountStatusService(
                runtime,
                reader,
                clock,
                new CatalogUserIdentityAuditEventFactoryAdapter(uuidV7),
                new CatalogCustomerSessionAuditEventFactoryAdapter(uuidV7),
                new CatalogOperatorSessionAuditEventFactoryAdapter(uuidV7),
                maxSuspensionsPerCycle
            ),
        status: (userId: string) => (db.prepare('SELECT status FROM users WHERE user_id = ?').get(userId) as { status: string }).status,
        epoch: (userId: string) =>
            (db.prepare('SELECT security_epoch FROM users WHERE user_id = ?').get(userId) as { security_epoch: number }).security_epoch,
        sessions: (userId: string) =>
            (
                db
                    .prepare('SELECT revoked_at_ms FROM sessions WHERE user_id = ? ORDER BY customer_id, session_id')
                    .all(userId) as readonly { revoked_at_ms: number | null }[]
            ).map(row => row.revoked_at_ms !== null),
        audit: (): readonly Record<string, unknown>[] =>
            (
                db.prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, rowid').all() as readonly {
                    payload_json: string;
                }[]
            ).map(row => JSON.parse(row.payload_json) as Record<string, unknown>),
    };
};

const withFixture = async (run: (fixture: Fixture) => Promise<void>): Promise<void> => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-provider-status-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const writer = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        seed(writer);
        await run(createFixture(runtime, writer));
    } finally {
        writer.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};

const seed = (writer: SqliteUnitOfWorkAdapter<undefined>): void => {
    const db = writer.connectionForInfrastructure;
    const customer = db.prepare(
        'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, 1, 1)'
    );
    customer.run(ALPHA, 'Alpha', 'active');
    customer.run(BETA, 'Beta', 'active');

    // [user, subject, issuer]: `foreign` is bound to another issuer and must never be read.
    for (const [userId, subject, issuer] of [
        ['victim', 'sub-victim', ISSUER],
        ['bystander', 'sub-bystander', ISSUER],
        ['gone', 'sub-gone', ISSUER],
        ['unreachable', 'sub-unreachable', ISSUER],
        ['operator', 'sub-operator', ISSUER],
        ['foreign', 'sub-foreign', 'https://other.example/realms/x'],
    ] as const) {
        db.prepare("INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, 'active', 0, 1, 1)").run(userId);
        db.prepare('INSERT INTO external_identities (issuer, subject, user_id, created_at_ms) VALUES (?, ?, ?, 1)').run(issuer, subject, userId);
    }

    db.prepare("INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms) VALUES ('operator', 'active', 1, NULL)").run();

    const session = db.prepare(`
        INSERT INTO sessions (
            session_id, user_id, customer_id, user_security_epoch, created_at_ms, last_activity_at_ms,
            idle_timeout_ms, idle_expires_at_ms, absolute_expires_at_ms, revoked_at_ms, version, authentication_connection_id
        ) VALUES (?, ?, ?, 0, 100000, 100000, 1800000, 9000000, 9500000, NULL, 0, 'test-connection')
    `);
    let index = 0;

    for (const [userId, customerId] of [
        ['victim', ALPHA],
        ['victim', BETA],
        ['bystander', ALPHA],
    ] as const) {
        index += 1;
        session.run(`018f47a2-7b3c-7def-8abc-00000000c${index.toString().padStart(3, '0')}`, userId, customerId);
    }
};
