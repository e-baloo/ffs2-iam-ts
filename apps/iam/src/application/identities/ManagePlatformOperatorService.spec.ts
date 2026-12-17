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
import { CatalogOperatorSessionAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogOperatorSessionAuditEventFactoryAdapter';
import { CatalogPlatformOperatorBindingAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogPlatformOperatorBindingAuditEventFactoryAdapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations/Duration';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import { ManagePlatformOperatorService } from './ManagePlatformOperatorService';

const ALPHA = parseCustomerId('1000000001');
const SESSIONS = {
    'operator-1': '018f47a2-7b3c-7def-8abc-00000000d001',
    'operator-2': '018f47a2-7b3c-7def-8abc-00000000d002',
    plain: '018f47a2-7b3c-7def-8abc-00000000d003',
} as const;
const OPERATOR_1 = { kind: 'platform-operator', id: 'operator-1' };

describe('ManagePlatformOperatorService grant', () => {
    it('inserts a binding for an active User, audited as the operator with the User as subject', () => {
        withFixture(f => {
            expect(f.grant('candidate')).toEqual({ status: 'completed', value: { userId: 'candidate', outcome: 'changed' } });

            expect(f.binding('candidate')).toMatchObject({ status: 'active', revoked_at_ms: null });
            expect(f.audit().map(e => [e.action, e.reasonCode, e.origin, e.actor, e.subject, e.scope])).toEqual([
                ['iam.operator.granted', 'completed', 'internal', OPERATOR_1, { type: 'user', id: 'candidate' }, undefined],
            ]);
        });
    });

    it('records the http origin only when the route says so and treats an active binding as unchanged without any event', () => {
        withFixture(f => {
            expect(f.service.grantOperator({ userId: 'candidate', authenticatedOperator: f.operators['operator-1'], origin: 'http' })).toMatchObject({
                status: 'completed',
            });
            expect(f.audit()[0]).toMatchObject({ origin: 'http' });

            expect(f.grant('candidate')).toEqual({ status: 'completed', value: { userId: 'candidate', outcome: 'unchanged' } });
            expect(f.grant('operator-2')).toMatchObject({ value: { outcome: 'unchanged' } });
            expect(f.audit()).toHaveLength(1);
        });
    });

    it('reactivates a revoked binding in place, keeping its creation time and reviving no old session', () => {
        withFixture(f => {
            f.revoke('operator-2');
            const revokedSession = f.operatorSessionRevoked('operator-2');

            expect(revokedSession).toBe(true);
            expect(f.grant('operator-2')).toMatchObject({ value: { outcome: 'changed' } });
            expect(f.binding('operator-2')).toEqual({ status: 'active', created_at_ms: 1, revoked_at_ms: null });
            expect(f.operatorSessionRevoked('operator-2')).toBe(true);
            expect(f.audit().map(e => e.action)).toEqual(['iam.operator.revoked', 'session.operator.revoked', 'iam.operator.granted']);
        });
    });

    it('denies and audits a non-active or unknown User and a malformed id, changing nothing', () => {
        withFixture(f => {
            const denied = (userId: unknown) => f.grant(userId as string);

            expect(denied('suspended-user')).toMatchObject({ status: 'denied', reasonCode: 'user-unavailable', auditPersisted: true });
            expect(denied('deleted-user')).toMatchObject({ status: 'denied', reasonCode: 'user-unavailable' });
            expect(denied('nobody')).toMatchObject({ status: 'denied', reasonCode: 'user-not-found' });
            expect(denied('')).toMatchObject({ status: 'denied', reasonCode: 'invalid-command' });
            expect(denied('x'.repeat(129))).toMatchObject({ status: 'denied', reasonCode: 'invalid-command' });
            expect(denied(42)).toMatchObject({ status: 'denied', reasonCode: 'invalid-command' });

            expect(f.binding('suspended-user')).toBeUndefined();
            expect(f.audit().map(e => [e.action, e.reasonCode, e.subject])).toEqual([
                ['iam.operator.change_denied', 'user-unavailable', { type: 'user', id: 'suspended-user' }],
                ['iam.operator.change_denied', 'user-unavailable', { type: 'user', id: 'deleted-user' }],
                ['iam.operator.change_denied', 'user-not-found', undefined],
                ['iam.operator.change_denied', 'invalid-command', undefined],
                ['iam.operator.change_denied', 'invalid-command', undefined],
                ['iam.operator.change_denied', 'invalid-command', undefined],
            ]);
        });
    });
});

describe('ManagePlatformOperatorService revoke', () => {
    it('revokes the binding and the User operator sessions only, one event per session, leaving the User and customer sessions alone', () => {
        withFixture(f => {
            f.addOperatorSession('operator-2-second', 'operator-2');

            expect(f.revoke('operator-2')).toEqual({ status: 'completed', value: { userId: 'operator-2', outcome: 'changed' } });

            expect(f.binding('operator-2')).toMatchObject({ status: 'revoked', revoked_at_ms: 1_000_000 });
            expect(f.operatorSessionRevoked('operator-2')).toBe(true);
            expect(f.operatorSessionRevoked('operator-1')).toBe(false);
            expect(f.status('operator-2')).toBe('active');
            expect(f.epoch('operator-2')).toBe(0);
            expect(f.customerSessionsRevoked('operator-2')).toBe(false);
            expect(f.audit().map(e => [e.action, e.actor, e.subject])).toEqual([
                ['iam.operator.revoked', OPERATOR_1, { type: 'user', id: 'operator-2' }],
                ['session.operator.revoked', OPERATOR_1, { type: 'operator-session', id: 'operator-2' }],
                ['session.operator.revoked', OPERATOR_1, { type: 'operator-session', id: 'operator-2' }],
            ]);
        });
    });

    it('is unchanged without any event for an already revoked binding or a User who is not an operator, and denies an unknown User', () => {
        withFixture(f => {
            expect(f.revoke('plain')).toMatchObject({ status: 'completed', value: { outcome: 'unchanged' } });
            f.revoke('operator-2');
            const eventsAfterRevoke = f.audit().length;

            expect(f.revoke('operator-2')).toMatchObject({ value: { outcome: 'unchanged' } });
            expect(f.audit()).toHaveLength(eventsAfterRevoke);
            expect(f.revoke('nobody')).toMatchObject({ status: 'denied', reasonCode: 'user-not-found' });
        });
    });

    it('refuses to revoke the last usable operator, self-revocation included, and leaves everything in place', () => {
        withFixture(f => {
            expect(f.revoke('operator-1')).toMatchObject({ status: 'completed' });
            f.revoke('operator-2');
        });

        withFixture(f => {
            f.revoke('operator-2');

            const result = f.revoke('operator-1');

            expect(result).toMatchObject({ status: 'denied', reasonCode: 'last-platform-operator', auditPersisted: true });
            expect(f.binding('operator-1')).toMatchObject({ status: 'active' });
            expect(f.operatorSessionRevoked('operator-1')).toBe(false);
            expect(f.audit().at(-1)).toMatchObject({
                action: 'iam.operator.change_denied',
                reasonCode: 'last-platform-operator',
                subject: { type: 'user', id: 'operator-1' },
            });
        });
    });

    it('does not count an operator whose User is suspended as usable', () => {
        withFixture(f => {
            f.sql("UPDATE users SET status = 'suspended' WHERE user_id = 'operator-2'");

            expect(f.revoke('operator-1')).toMatchObject({ status: 'denied', reasonCode: 'last-platform-operator' });
            // The unusable operator can be dropped at no cost, even though it holds an active binding.
            expect(f.revoke('operator-2')).toMatchObject({ status: 'completed', value: { outcome: 'changed' } });
        });
    });

    it('stops a revoked operator from acting and lets a re-granted one act again', () => {
        withFixture(f => {
            f.revoke('operator-2');
            const asRevoked = (userId: string) =>
                f.service.grantOperator({ userId, authenticatedOperator: f.operators['operator-2'] });

            expect(asRevoked('candidate')).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            // A revoked binding still exists, so the denial names the caller as the platform operator they were.
            expect(f.audit().at(-1)).toMatchObject({ actor: { kind: 'platform-operator', id: 'operator-2' } });
            expect(f.binding('candidate')).toBeUndefined();

            f.grant('operator-2');
            // Its old sessions stay dead; a fresh session is needed to act again.
            expect(asRevoked('candidate')).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            const freshSessionId = '018f47a2-7b3c-7def-8abc-00000000d0ff';
            f.addOperatorSession(freshSessionId, 'operator-2');
            expect(
                f.service.grantOperator({
                    userId: 'candidate',
                    authenticatedOperator: { ...f.operators['operator-2'], sessionId: parseUuidV7(freshSessionId) },
                })
            ).toMatchObject({ status: 'completed', value: { outcome: 'changed' } });
        });
    });
});

describe('ManagePlatformOperatorService caller gate', () => {
    it('denies a caller that is not an authenticated active operator with strictly fresh proof, for both changes', () => {
        withFixture(f => {
            const callers = [undefined, null, {}, { kind: 'operator-session', userId: 'plain' }, f.operators.plain];

            for (const caller of callers) {
                for (const change of ['grantOperator', 'revokeOperator'] as const) {
                    expect(f.service[change]({ userId: 'operator-2', authenticatedOperator: caller })).toMatchObject({
                        status: 'denied',
                        reasonCode: 'actor-not-authorized',
                    });
                }
            }

            f.setNowMs(1_300_000);
            expect(f.revoke('operator-2')).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            f.setNowMs(1_000_000);

            expect(f.binding('operator-2')).toMatchObject({ status: 'active' });
            expect(f.binding('candidate')).toBeUndefined();
            expect(f.audit().every(e => e.action === 'iam.operator.change_denied' && e.subject === undefined)).toBe(true);
            expect(f.audit().some(e => (e.actor as { kind?: string } | undefined)?.kind === 'user')).toBe(true);
        });
    });

    it('rejects an invalid clock bound at construction', () => {
        expect(
            () =>
                new ManagePlatformOperatorService(
                    {} as never,
                    { now: () => parseUnixTimestampSeconds(1) },
                    {} as never,
                    {} as never,
                    -1
                )
        ).toThrow(RangeError);
    });
});

type Fixture = ReturnType<typeof createFixture>;

const withFixture = (run: (fixture: Fixture) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-operator-binding-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const writer = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        seed(writer);
        run(createFixture(runtime, writer));
    } finally {
        writer.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};

const operatorPrincipal = (userId: string, sessionId: string) =>
    Object.freeze({
        kind: 'operator-session' as const,
        userId,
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

const insertOperatorSession = (db: Database.Database, sessionId: string, userId: string): void => {
    db.prepare(`
        INSERT INTO operator_sessions (
            session_id, user_id, user_security_epoch, created_at_ms, last_activity_at_ms, idle_timeout_ms,
            idle_expires_at_ms, absolute_expires_at_ms, authentication_connection_id, proof_version, proof_method,
            proof_user_verified, authenticated_at_ms, timestamp_precision_ms
        ) VALUES (?, ?, 0, 100000, 100000, 1800000, 1900000, 2000000, 'test-connection', 1, 'webauthn', 1, 900000, 1000)
    `).run(sessionId, userId);
};

const createFixture = (runtime: SqliteApplicationRuntime, writer: SqliteUnitOfWorkAdapter<undefined>) => {
    let nowMs = 1_000_000;
    let counter = 0;
    const uuidV7 = {
        generate: () => parseUuidV7(`018f47a2-7b3c-7def-8abc-${(++counter).toString(16).padStart(12, '0')}`),
    };
    const service = new ManagePlatformOperatorService(
        runtime,
        { now: () => parseUnixTimestampSeconds(nowMs / 1_000) },
        new CatalogPlatformOperatorBindingAuditEventFactoryAdapter(uuidV7),
        new CatalogOperatorSessionAuditEventFactoryAdapter(uuidV7),
        0
    );
    const operators = {
        'operator-1': operatorPrincipal('operator-1', SESSIONS['operator-1']),
        'operator-2': operatorPrincipal('operator-2', SESSIONS['operator-2']),
        plain: operatorPrincipal('plain', SESSIONS.plain),
    };
    const db = writer.connectionForInfrastructure;

    return {
        service,
        operators,
        grant: (userId: string) => service.grantOperator({ userId, authenticatedOperator: operators['operator-1'] }),
        revoke: (userId: string) => service.revokeOperator({ userId, authenticatedOperator: operators['operator-1'] }),
        setNowMs: (value: number) => {
            nowMs = value;
        },
        sql: (statement: string) => void db.exec(statement),
        addOperatorSession: (sessionId: string, userId: string) => insertOperatorSession(db, sessionId, userId),
        binding: (userId: string) =>
            db.prepare('SELECT status, created_at_ms, revoked_at_ms FROM platform_operator_bindings WHERE user_id = ?').get(userId) as
                | { status: string; created_at_ms: number; revoked_at_ms: number | null }
                | undefined,
        status: (userId: string) => (db.prepare('SELECT status FROM users WHERE user_id = ?').get(userId) as { status: string }).status,
        epoch: (userId: string) =>
            (db.prepare('SELECT security_epoch FROM users WHERE user_id = ?').get(userId) as { security_epoch: number }).security_epoch,
        operatorSessionRevoked: (userId: string) =>
            (db.prepare('SELECT revoked_at_ms FROM operator_sessions WHERE user_id = ?').all(userId) as readonly { revoked_at_ms: number | null }[]).every(
                row => row.revoked_at_ms !== null
            ),
        customerSessionsRevoked: (userId: string) =>
            (db.prepare('SELECT revoked_at_ms FROM sessions WHERE user_id = ?').all(userId) as readonly { revoked_at_ms: number | null }[]).some(
                row => row.revoked_at_ms !== null
            ),
        audit: (): readonly Record<string, unknown>[] =>
            (
                db.prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, rowid').all() as readonly {
                    payload_json: string;
                }[]
            ).map(row => JSON.parse(row.payload_json) as Record<string, unknown>),
    };
};

const seed = (writer: SqliteUnitOfWorkAdapter<undefined>): void => {
    const db = writer.connectionForInfrastructure;

    db.prepare("INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, 'Alpha', 'active', 1, 1)").run(ALPHA);

    for (const [userId, status] of [
        ['operator-1', 'active'],
        ['operator-2', 'active'],
        ['plain', 'active'],
        ['candidate', 'active'],
        ['suspended-user', 'suspended'],
        ['deleted-user', 'deleted'],
    ] as const) {
        db.prepare('INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, ?, 0, 1, 1)').run(userId, status);
    }

    for (const operator of ['operator-1', 'operator-2']) {
        db.prepare("INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms) VALUES (?, 'active', 1, NULL)").run(operator);
    }

    // Global operator sessions carry the proof evidence the operator gate re-reads.
    for (const [userId, sessionId] of Object.entries(SESSIONS)) {
        insertOperatorSession(db, sessionId, userId);
    }

    // A customer session of operator-2 proves that revoking the binding leaves customer sessions alone.
    db.prepare("INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES ('operator-2', ?, 'active', 1, 1)").run(ALPHA);
    db.prepare(`
        INSERT INTO sessions (
            session_id, user_id, customer_id, user_security_epoch, created_at_ms, last_activity_at_ms,
            idle_timeout_ms, idle_expires_at_ms, absolute_expires_at_ms, revoked_at_ms, version, authentication_connection_id
        ) VALUES ('018f47a2-7b3c-7def-8abc-00000000e001', 'operator-2', ?, 0, 100000, 100000, 1800000, 1900000, 2000000, NULL, 0, 'test-connection')
    `).run(ALPHA);
    db.prepare(`
        INSERT INTO session_authentication_evidence (
            session_id, proof_version, proof_method, proof_user_verified, authenticated_at_ms, timestamp_precision_ms
        ) VALUES ('018f47a2-7b3c-7def-8abc-00000000e001', 1, 'webauthn', 1, 900000, 1000)
    `).run();
};
