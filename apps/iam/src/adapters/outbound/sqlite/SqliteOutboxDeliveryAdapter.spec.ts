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

describe('SQLite outbox delivery adapter', () => {
    it('claims rows in stable order, reclaims expired leases, and fences stale acknowledgements', () => {
        withRuntime(runtime => {
            append(runtime, 'event-b', 2);
            append(runtime, 'event-a', 1);

            const firstClaim = runtime.claimBatch({
                nowMs: 2,
                leaseExpiresAtMs: 20,
                leaseOwner: 'worker-a',
                limit: 2,
            });
            expect(firstClaim.map(event => event.eventId)).toEqual(['event-a', 'event-b']);
            expect(
                runtime.claimBatch({
                    nowMs: 19,
                    leaseExpiresAtMs: 30,
                    leaseOwner: 'worker-b',
                    limit: 10,
                })
            ).toEqual([]);

            const reclaimed = runtime.claimBatch({
                nowMs: 20,
                leaseExpiresAtMs: 40,
                leaseOwner: 'worker-b',
                limit: 10,
            });

            expect(reclaimed.map(event => event.eventId)).toEqual(['event-a', 'event-b']);
            expect(runtime.markPublished('event-a', 'worker-a', 21)).toBe(false);
            expect(runtime.markPublished('event-a', 'worker-b', 21)).toBe(true);
        });
    });

    it('retries failed rows only after the scheduled time and increments the durable attempt count', () => {
        withRuntime(runtime => {
            append(runtime, 'event-retry', 10);
            const [claimed] = runtime.claimBatch({
                nowMs: 10,
                leaseExpiresAtMs: 100,
                leaseOwner: 'worker-a',
                limit: 1,
            });

            expect(claimed).toBeDefined();
            expect(
                runtime.recordFailure({
                    eventId: 'event-retry',
                    leaseOwner: 'worker-a',
                    nowMs: 20,
                    nextAttemptAtMs: 50,
                    quarantine: false,
                    safeErrorCode: 'outbox-publish-failed',
                })
            ).toBe(true);
            expect(
                runtime.claimBatch({
                    nowMs: 49,
                    leaseExpiresAtMs: 100,
                    leaseOwner: 'worker-b',
                    limit: 1,
                })
            ).toEqual([]);

            const retried = runtime.claimBatch({
                nowMs: 50,
                leaseExpiresAtMs: 100,
                leaseOwner: 'worker-b',
                limit: 1,
            });

            expect(retried).toHaveLength(1);
            expect(retried[0]?.retryCount).toBe(1);
        });
    });

    it('retains quarantined payloads instead of deleting poison events', () => {
        withRuntime((runtime, filename) => {
            append(runtime, 'event-poison', 10);
            runtime.claimBatch({
                nowMs: 10,
                leaseExpiresAtMs: 100,
                leaseOwner: 'worker-a',
                limit: 1,
            });
            expect(
                runtime.recordFailure({
                    eventId: 'event-poison',
                    leaseOwner: 'worker-a',
                    nowMs: 20,
                    nextAttemptAtMs: 20,
                    quarantine: true,
                    safeErrorCode: 'invalid-event-schema',
                })
            ).toBe(true);
            expect(
                runtime.claimBatch({
                    nowMs: 1_000,
                    leaseExpiresAtMs: 2_000,
                    leaseOwner: 'worker-b',
                    limit: 1,
                })
            ).toEqual([]);

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT state, last_error, payload_json FROM outbox_events WHERE event_id = ?')
                        .get('event-poison')
                ).toMatchObject({ state: 'quarantined', last_error: 'invalid-event-schema' });
            } finally {
                reader.close();
            }
        });
    });

    it('recovers an expired lease after closing and reopening the application runtime', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-outbox-restart-'));
        const filename = join(directory, 'iam.sqlite');
        let runtime = new SqliteApplicationRuntime(filename);

        try {
            append(runtime, 'event-restart', 10);
            expect(
                runtime.claimBatch({
                    nowMs: 10,
                    leaseExpiresAtMs: 20,
                    leaseOwner: 'worker-before-restart',
                    limit: 1,
                })
            ).toHaveLength(1);
            runtime.onApplicationShutdown();
            runtime = new SqliteApplicationRuntime(filename);

            const recovered = runtime.claimBatch({
                nowMs: 20,
                leaseExpiresAtMs: 40,
                leaseOwner: 'worker-after-restart',
                limit: 1,
            });

            expect(recovered.map(event => event.eventId)).toEqual(['event-restart']);
            expect(runtime.markPublished('event-restart', 'worker-after-restart', 21)).toBe(true);
        } finally {
            runtime.onApplicationShutdown();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('reports payload-free pending, retry, quarantine and publication metrics', () => {
        withRuntime(runtime => {
            append(runtime, 'event-published-metrics', 100);
            runtime.claimBatch({ nowMs: 100, leaseExpiresAtMs: 200, leaseOwner: 'worker-a', limit: 1 });
            expect(runtime.markPublished('event-published-metrics', 'worker-a', 110)).toBe(true);

            append(runtime, 'event-pending-metrics', 200);
            append(runtime, 'event-quarantined-metrics', 250);
            runtime.claimBatch({ nowMs: 250, leaseExpiresAtMs: 300, leaseOwner: 'worker-b', limit: 10 });
            runtime.recordFailure({
                eventId: 'event-quarantined-metrics',
                leaseOwner: 'worker-b',
                nowMs: 260,
                nextAttemptAtMs: 260,
                quarantine: true,
                safeErrorCode: 'payload-rejected',
            });

            expect(runtime.readMetrics(500)).toEqual({
                pendingCount: 1,
                pendingPayloadBytes: expect.any(Number),
                oldestPendingAgeMs: 300,
                retryAttempts: 1,
                quarantinedCount: 1,
                publishedCount: 1,
                averagePublicationLagMs: 10,
            });
            expect(runtime.readMetrics(500).pendingPayloadBytes).toBeGreaterThan(0);
        });
    });
});

const withRuntime = (run: (runtime: SqliteApplicationRuntime, filename: string) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-outbox-delivery-'));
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
