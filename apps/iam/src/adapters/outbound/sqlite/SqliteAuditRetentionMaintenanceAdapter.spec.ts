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
import { SqliteApplicationRuntime } from './SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from './SqliteUnitOfWorkAdapter';

describe('SQLite audit retention maintenance', () => {
    it('selects only published evidence and removes the audit/outbox pair atomically', () => {
        withRuntime((runtime, filename) => {
            append(runtime, 'published-old', 100);
            publish(runtime, 'published-old', 'worker-a', 100, 200, 110);
            append(runtime, 'pending-old', 200);
            runtime.claimBatch({ nowMs: 200, leaseExpiresAtMs: 250, leaseOwner: 'worker-pending', limit: 1 });
            expect(
                runtime.recordFailure({
                    eventId: 'pending-old',
                    leaseOwner: 'worker-pending',
                    nowMs: 210,
                    nextAttemptAtMs: 10_000,
                    quarantine: false,
                    safeErrorCode: 'temporary-publish-failure',
                })
            ).toBe(true);
            append(runtime, 'quarantined-old', 300);
            runtime.claimBatch({ nowMs: 300, leaseExpiresAtMs: 400, leaseOwner: 'worker-b', limit: 1 });
            expect(
                runtime.recordFailure({
                    eventId: 'quarantined-old',
                    leaseOwner: 'worker-b',
                    nowMs: 310,
                    nextAttemptAtMs: 310,
                    quarantine: true,
                    safeErrorCode: 'payload-rejected',
                })
            ).toBe(true);

            expect(runtime.listPublishedCandidates(1_000, 10)).toEqual([
                { eventId: 'published-old', occurredAtMs: 100 },
            ]);
            expect(runtime.deletePublishedEvidence(['published-old', 'pending-old', 'quarantined-old'])).toBe(1);

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT event_id, state FROM outbox_events ORDER BY event_id')
                        .all()
                ).toEqual([
                    { event_id: 'pending-old', state: 'pending' },
                    { event_id: 'quarantined-old', state: 'quarantined' },
                ]);
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT event_id FROM audit_events ORDER BY event_id')
                        .all()
                ).toEqual([{ event_id: 'pending-old' }, { event_id: 'quarantined-old' }]);
            } finally {
                reader.close();
            }
        });
    });

    it('rolls back outbox deletion if audit evidence deletion fails', () => {
        withRuntime((runtime, filename) => {
            append(runtime, 'published-rollback', 100);
            publish(runtime, 'published-rollback', 'worker-a', 100, 200, 110);
            const triggerConnection = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                triggerConnection.connectionForInfrastructure.exec(`
                    CREATE TRIGGER reject_audit_retention_delete
                    BEFORE DELETE ON audit_events
                    BEGIN
                        SELECT RAISE(FAIL, 'audit delete unavailable');
                    END;
                `);
            } finally {
                triggerConnection.close();
            }

            expect(() => runtime.deletePublishedEvidence(['published-rollback'])).toThrow(
                'audit delete unavailable'
            );

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT state FROM outbox_events WHERE event_id = ?')
                        .get('published-rollback')
                ).toEqual({ state: 'published' });
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT count(*) AS count FROM audit_events WHERE event_id = ?')
                        .get('published-rollback')
                ).toEqual({ count: 1 });
            } finally {
                reader.close();
            }
        });
    });
});

const withRuntime = (run: (runtime: SqliteApplicationRuntime, filename: string) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-audit-retention-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);

    try {
        run(runtime, filename);
    } finally {
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};

const append = (runtime: SqliteApplicationRuntime, eventId: string, occurredAtMs: number): void => {
    runtime.runInTransaction(transaction =>
        transaction.auditOutbox.append({
            eventId,
            schemaVersion: 1,
            occurredAtMs,
            action: 'user.identity.provisioned',
            reasonCode: 'completed',
            origin: 'internal',
        })
    );
};

const publish = (
    runtime: SqliteApplicationRuntime,
    eventId: string,
    leaseOwner: string,
    nowMs: number,
    leaseExpiresAtMs: number,
    publishedAtMs: number
): void => {
    runtime.claimBatch({ nowMs, leaseExpiresAtMs, leaseOwner, limit: 1 });
    expect(runtime.markPublished(eventId, leaseOwner, publishedAtMs)).toBe(true);
};
