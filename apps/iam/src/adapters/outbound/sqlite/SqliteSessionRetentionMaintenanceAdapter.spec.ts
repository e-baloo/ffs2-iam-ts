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
import { SqliteApplicationRuntime } from './SqliteApplicationRuntime';
import { SqliteSessionRetentionMaintenanceAdapter } from './SqliteSessionRetentionMaintenanceAdapter';
import { SqliteUnitOfWorkAdapter } from './SqliteUnitOfWorkAdapter';

const CUTOFF = 1_000_000;
const CUSTOMER = '1000000001';

describe('SqliteSessionRetentionMaintenanceAdapter', () => {
    it('purges ended customer sessions with their families, credentials and evidence, and only those', () => {
        withFixture(f => {
            f.customerSession('idle-ended', { idleExpiresAtMs: CUTOFF });
            f.customerSession('revoked-ended', { idleExpiresAtMs: 5_000_000, revokedAtMs: CUTOFF - 1 });
            f.customerSession('idle-recent', { idleExpiresAtMs: CUTOFF + 1 });
            f.customerSession('revoked-recent', { idleExpiresAtMs: 5_000_000, revokedAtMs: CUTOFF + 1 });
            f.customerSession('active', { idleExpiresAtMs: 5_000_000 });

            expect(f.adapter.purgeEndedCustomerSessions(CUTOFF, 100)).toBe(2);

            expect(f.ids('sessions')).toEqual(['active', 'idle-recent', 'revoked-recent']);
            expect(f.ids('session_authentication_evidence', 'session_id')).toEqual(['active', 'idle-recent', 'revoked-recent']);
            expect(f.ids('refresh_families', 'session_id')).toEqual(['active', 'idle-recent', 'revoked-recent']);
            // Two credentials per kept session (one consumed, one active), none left for the purged ones.
            expect(f.count('refresh_credentials')).toBe(6);
        });
    });

    it('purges ended operator sessions with their families and credentials, leaving customer data alone', () => {
        withFixture(f => {
            f.operatorSession('op-ended', { idleExpiresAtMs: CUTOFF - 10 });
            f.operatorSession('op-revoked', { idleExpiresAtMs: 5_000_000, revokedAtMs: CUTOFF });
            f.operatorSession('op-active', { idleExpiresAtMs: 5_000_000 });
            f.customerSession('idle-ended', { idleExpiresAtMs: CUTOFF });

            expect(f.adapter.purgeEndedOperatorSessions(CUTOFF, 100)).toBe(2);

            expect(f.ids('operator_sessions')).toEqual(['op-active']);
            expect(f.ids('operator_refresh_families', 'session_id')).toEqual(['op-active']);
            expect(f.count('operator_refresh_credentials')).toBe(2);
            expect(f.count('sessions')).toBe(1);
            expect(f.count('refresh_credentials')).toBe(2);
        });
    });

    it('purges finished selection contexts whatever their status and keeps the live ones', () => {
        withFixture(f => {
            f.context('pending-expired', 'pending', CUTOFF);
            f.context('confirmed-old', 'confirmed', CUTOFF - 5_000, CUTOFF - 6_000);
            f.context('cancelled-old', 'cancelled', CUTOFF - 6_000, CUTOFF - 7_000);
            f.context('pending-live', 'pending', CUTOFF + 1);

            expect(f.adapter.purgeFinishedSelectionContexts(CUTOFF, 100)).toBe(3);
            expect(f.count('customer_selection_contexts')).toBe(1);
        });
    });

    it('removes at most the requested number of whole sessions per call and drains over repeated calls', () => {
        withFixture(f => {
            for (const id of ['a', 'b', 'c', 'd', 'e']) {
                f.customerSession(id, { idleExpiresAtMs: CUTOFF });
            }

            expect(f.adapter.purgeEndedCustomerSessions(CUTOFF, 2)).toBe(2);
            expect(f.count('sessions')).toBe(3);
            // Whole aggregates only: no orphan family, credential or evidence remains for a purged session.
            expect(f.count('refresh_families')).toBe(3);
            expect(f.count('refresh_credentials')).toBe(6);
            expect(f.count('session_authentication_evidence')).toBe(3);
            expect(f.adapter.purgeEndedCustomerSessions(CUTOFF, 2)).toBe(2);
            expect(f.adapter.purgeEndedCustomerSessions(CUTOFF, 2)).toBe(1);
            expect(f.adapter.purgeEndedCustomerSessions(CUTOFF, 2)).toBe(0);
        });
    });

    it('never touches audit or outbox evidence and rejects malformed requests', () => {
        withFixture(f => {
            f.customerSession('idle-ended', { idleExpiresAtMs: CUTOFF });
            f.sql(
                "INSERT INTO audit_events (event_id, schema_version, occurred_at_ms, action, reason_code, origin, actor_kind, actor_id, subject_type, subject_id) VALUES ('018f47a2-7b3c-7def-8abc-000000000001', 1, 1, 'session.customer.created', 'completed', 'internal', 'user', 'u', 'customer-session', 'u')"
            );

            f.adapter.purgeEndedCustomerSessions(CUTOFF, 10);

            expect(f.count('audit_events')).toBe(1);

            for (const [notAfterMs, limit] of [
                [-1, 10],
                [1.5, 10],
                [CUTOFF, 0],
                [CUTOFF, 501],
                [CUTOFF, 1.5],
            ] as const) {
                expect(() => f.adapter.purgeEndedCustomerSessions(notAfterMs, limit)).toThrow(TypeError);
                expect(() => f.adapter.purgeEndedOperatorSessions(notAfterMs, limit)).toThrow(TypeError);
                expect(() => f.adapter.purgeFinishedSelectionContexts(notAfterMs, limit)).toThrow(TypeError);
            }
        });
    });
});

type Fixture = ReturnType<typeof createFixture>;

const withFixture = (run: (fixture: Fixture) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-session-retention-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const writer = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        run(createFixture(writer.connectionForInfrastructure));
    } finally {
        writer.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};

const createFixture = (db: Database.Database) => {
    db.prepare("INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, 'Alpha', 'active', 1, 1)").run(CUSTOMER);
    db.prepare("INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES ('user-1', 'active', 0, 1, 1)").run();
    db.prepare("INSERT INTO external_identities (issuer, subject, user_id, created_at_ms) VALUES ('https://issuer.example.test', 'subject-1', 'user-1', 1)").run();
    let digest = 0;
    const nextDigest = () => (++digest).toString(16).padStart(64, '0');

    const refresh = (
        sessionTable: 'refresh' | 'operator',
        sessionId: string
    ) => {
        const families = sessionTable === 'refresh' ? 'refresh_families' : 'operator_refresh_families';
        const credentials = sessionTable === 'refresh' ? 'refresh_credentials' : 'operator_refresh_credentials';
        const familyId = `family-${sessionId}`;
        const consumed = nextDigest();
        const active = nextDigest();

        db.prepare(`INSERT INTO ${families} (family_id, session_id, created_at_ms, absolute_expires_at_ms) VALUES (?, ?, 100, 9000000)`).run(familyId, sessionId);
        db.prepare(
            `INSERT INTO ${credentials} (credential_digest, family_id, issued_at_ms, expires_at_ms, consumed_at_ms, replaced_by_digest) VALUES (?, ?, 100, 9000000, 200, ?)`
        ).run(consumed, familyId, active);
        db.prepare(`INSERT INTO ${credentials} (credential_digest, family_id, issued_at_ms, expires_at_ms) VALUES (?, ?, 200, 9000000)`).run(active, familyId);
    };

    return {
        adapter: new SqliteSessionRetentionMaintenanceAdapter(db),
        sql: (statement: string) => void db.exec(statement),
        count: (table: string) => (db.prepare(`SELECT count(*) AS count FROM ${table}`).get() as { count: number }).count,
        ids: (table: string, column = 'session_id') =>
            (db.prepare(`SELECT ${column} AS id FROM ${table} ORDER BY ${column}`).all() as readonly { id: string }[]).map(row => row.id),
        customerSession: (sessionId: string, options: { idleExpiresAtMs: number; revokedAtMs?: number }) => {
            db.prepare(`
                INSERT INTO sessions (
                    session_id, user_id, customer_id, user_security_epoch, created_at_ms, last_activity_at_ms,
                    idle_timeout_ms, idle_expires_at_ms, absolute_expires_at_ms, revoked_at_ms, version, authentication_connection_id
                ) VALUES (?, 'user-1', ?, 0, 100, 100, 1000, ?, 9000000, ?, 0, 'test-connection')
            `).run(sessionId, CUSTOMER, options.idleExpiresAtMs, options.revokedAtMs ?? null);
            db.prepare(`
                INSERT INTO session_authentication_evidence (
                    session_id, proof_version, proof_method, proof_user_verified, authenticated_at_ms, timestamp_precision_ms
                ) VALUES (?, 1, 'webauthn', 1, 100, 1000)
            `).run(sessionId);
            refresh('refresh', sessionId);
        },
        operatorSession: (sessionId: string, options: { idleExpiresAtMs: number; revokedAtMs?: number }) => {
            db.prepare(`
                INSERT INTO operator_sessions (
                    session_id, user_id, user_security_epoch, created_at_ms, last_activity_at_ms, idle_timeout_ms,
                    idle_expires_at_ms, absolute_expires_at_ms, authentication_connection_id, proof_version, proof_method,
                    proof_user_verified, authenticated_at_ms, timestamp_precision_ms, revoked_at_ms
                ) VALUES (?, 'user-1', 0, 100, 100, 1000, ?, 9000000, 'operator-connection', 1, 'webauthn', 1, 100, 1000, ?)
            `).run(sessionId, options.idleExpiresAtMs, options.revokedAtMs ?? null);
            refresh('operator', sessionId);
        },
        context: (ticket: string, status: 'pending' | 'confirmed' | 'cancelled', expiresAtMs: number, consumedAtMs?: number) => {
            const digestOf = (value: string) => Buffer.from(value).toString('hex').padEnd(64, '0');

            db.prepare(`
                INSERT INTO customer_selection_contexts (
                    ticket_digest, browser_binding_digest, user_id, issuer, subject, connection_id, user_security_epoch,
                    proof_version, proof_method, proof_user_verified, authenticated_at_ms, timestamp_precision_ms,
                    created_at_ms, expires_at_ms, status, consumed_at_ms
                ) VALUES (?, ?, 'user-1', 'https://issuer.example.test', 'subject-1', 'conn', 0, 1, 'webauthn', 1, 100, 1000, ?, ?, ?, ?)
            `).run(digestOf(ticket), digestOf(`${ticket}-binding`), expiresAtMs - 2_000, expiresAtMs, status, consumedAtMs ?? null);
        },
    };
};
