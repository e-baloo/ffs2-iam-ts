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
import Database from 'better-sqlite3';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MaintenanceLease } from '../../../application/maintenance/MaintenanceLease';
import { parseUnixTimestampSeconds } from '../../../domain/durations/Duration';
import { SessionRetentionCleanupScheduler } from '../scheduling/SessionRetentionCleanupScheduler';
import { SqliteApplicationRuntime } from './SqliteApplicationRuntime';
import { SqliteMaintenanceLeaseAdapter } from './SqliteMaintenanceLeaseAdapter';

afterEach(() => {
    vi.useRealTimers();
});

describe('SqliteMaintenanceLeaseAdapter', () => {
    it('grants one owner at a time, renews for the owner and hands over only after expiry', () => {
        withDatabase(({ leases }) => {
            expect(leases.tryAcquire('task', 'worker-a', 1_000, 500)).toBe(true);
            expect(leases.tryAcquire('task', 'worker-b', 1_499, 500)).toBe(false);
            // The owner may renew early; another worker still loses against the renewed term.
            expect(leases.tryAcquire('task', 'worker-a', 1_400, 500)).toBe(true);
            expect(leases.tryAcquire('task', 'worker-b', 1_899, 500)).toBe(false);
            // The expiry instant itself is free.
            expect(leases.tryAcquire('task', 'worker-b', 1_900, 500)).toBe(true);
            expect(leases.tryAcquire('task', 'worker-a', 1_901, 500)).toBe(false);
        });
    });

    it('keeps tasks independent and rejects malformed requests', () => {
        withDatabase(({ leases }) => {
            expect(leases.tryAcquire('task-1', 'worker-a', 0, 10)).toBe(true);
            expect(leases.tryAcquire('task-2', 'worker-b', 0, 10)).toBe(true);

            for (const [task, owner, nowMs, ttlMs] of [
                ['', 'o', 0, 1],
                ['t'.repeat(65), 'o', 0, 1],
                ['t', '', 0, 1],
                ['t', 'o'.repeat(129), 0, 1],
                ['t', 'o', -1, 1],
                ['t', 'o', 0, 0],
                ['t', 'o', 1.5, 1],
            ] as const) {
                expect(() => leases.tryAcquire(task, owner, nowMs, ttlMs)).toThrow(TypeError);
            }
        });
    });

    it('lets exactly one of two workers on separate connections win, so the task runs once per interval', async () => {
        vi.useFakeTimers();
        vi.setSystemTime(new Date(2_000_000_000));

        await withDatabaseAsync(async ({ filename, leases }) => {
            const second = new Database(filename);

            try {
                const clock = { now: () => parseUnixTimestampSeconds(Math.floor(Date.now() / 1_000)) };
                const runs: string[] = [];
                const scheduler = (name: string, connectionLeases: SqliteMaintenanceLeaseAdapter) =>
                    new SessionRetentionCleanupScheduler(
                        {
                            runOnce: async () => {
                                runs.push(name);

                                return { customerSessions: 0, operatorSessions: 0, selectionContexts: 0 };
                            },
                        },
                        10_000,
                        () => undefined,
                        new MaintenanceLease(connectionLeases, clock, 'session-retention-cleanup', name, 10_000)
                    );
                const a = scheduler('worker-a', leases);
                const b = scheduler('worker-b', new SqliteMaintenanceLeaseAdapter(second));

                a.onModuleInit();
                b.onModuleInit();
                await vi.advanceTimersByTimeAsync(10_000);
                expect(runs).toHaveLength(1);
                await vi.advanceTimersByTimeAsync(10_000);
                await vi.advanceTimersByTimeAsync(10_000);

                // One run per interval in total, never two workers in the same interval.
                expect(runs).toHaveLength(3);
                await Promise.all([a.onModuleDestroy(), b.onModuleDestroy()]);
            } finally {
                second.close();
            }
        });
    });
});

describe('MaintenanceLease', () => {
    const clock = { now: () => parseUnixTimestampSeconds(10) };

    it('passes the task, owner, time in milliseconds and term to the store', () => {
        const store = { tryAcquire: vi.fn(() => true) };

        expect(new MaintenanceLease(store, clock, 'task', 'worker', 5_000).tryAcquire()).toBe(true);
        expect(store.tryAcquire).toHaveBeenCalledExactlyOnceWith('task', 'worker', 10_000, 5_000);
    });

    it('skips the cycle when the store fails and rejects an invalid term', () => {
        const failing = {
            tryAcquire: () => {
                throw new Error('database detail');
            },
        };

        expect(new MaintenanceLease(failing, clock, 'task', 'worker', 5_000).tryAcquire()).toBe(false);
        expect(() => new MaintenanceLease(failing, clock, 'task', 'worker', 0)).toThrow(RangeError);
    });
});

const withDatabase = (run: (fixture: { filename: string; leases: SqliteMaintenanceLeaseAdapter }) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-maintenance-lease-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const connection = new Database(filename);

    try {
        run({ filename, leases: new SqliteMaintenanceLeaseAdapter(connection) });
    } finally {
        connection.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};

const withDatabaseAsync = async (
    run: (fixture: { filename: string; leases: SqliteMaintenanceLeaseAdapter }) => Promise<void>
): Promise<void> => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-maintenance-lease-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const connection = new Database(filename);

    try {
        await run({ filename, leases: new SqliteMaintenanceLeaseAdapter(connection) });
    } finally {
        connection.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
