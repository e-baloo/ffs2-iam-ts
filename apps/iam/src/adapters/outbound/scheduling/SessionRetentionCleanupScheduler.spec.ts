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

import { afterEach, describe, expect, it, vi } from 'vitest';
import type { SessionRetentionCleanupResult } from '../../../application/maintenance/SessionRetentionCleanupService';
import { SessionRetentionCleanupScheduler } from './SessionRetentionCleanupScheduler';

const NOTHING: SessionRetentionCleanupResult = Object.freeze({ customerSessions: 0, operatorSessions: 0, selectionContexts: 0 });

afterEach(() => {
    vi.useRealTimers();
});

describe('SessionRetentionCleanupScheduler', () => {
    it('runs a pass per interval, never overlapping, and stops cleanly on destroy', async () => {
        vi.useFakeTimers();
        let active = 0;
        let maxActive = 0;
        let runs = 0;
        const scheduler = new SessionRetentionCleanupScheduler(
            {
                runOnce: async () => {
                    runs += 1;
                    active += 1;
                    maxActive = Math.max(maxActive, active);
                    await new Promise(resolve => setTimeout(resolve, 250));
                    active -= 1;

                    return NOTHING;
                },
            },
            100,
            () => undefined
        );

        scheduler.onModuleInit();
        await vi.advanceTimersByTimeAsync(99);
        expect(runs).toBe(0);
        await vi.advanceTimersByTimeAsync(1);
        expect(runs).toBe(1);
        await vi.advanceTimersByTimeAsync(250 + 100);
        expect(runs).toBe(2);
        expect(maxActive).toBe(1);

        const destroyed = scheduler.onModuleDestroy();
        await vi.advanceTimersByTimeAsync(300);
        await destroyed;
        await vi.advanceTimersByTimeAsync(1_000);
        expect(runs).toBe(2);
        expect(vi.getTimerCount()).toBe(0);
    });

    it('survives a failing pass and logs only counts or a generic failure, never details', async () => {
        vi.useFakeTimers();
        const lines: string[] = [];
        const outcomes: (() => SessionRetentionCleanupResult)[] = [
            () => {
                throw new Error('secret-bearing detail user-42');
            },
            () => ({ customerSessions: 2, operatorSessions: 1, selectionContexts: 0 }),
            () => NOTHING,
        ];
        let call = 0;
        const scheduler = new SessionRetentionCleanupScheduler(
            { runOnce: () => Promise.resolve().then(() => outcomes[call++ % 3]!()) },
            10,
            line => lines.push(line)
        );

        scheduler.onModuleInit();
        await vi.advanceTimersByTimeAsync(35);
        await scheduler.onModuleDestroy();

        expect(call).toBe(3);
        expect(lines.map(line => JSON.parse(line) as Record<string, unknown>)).toEqual([
            { component: 'iam', type: 'session-retention-cleanup-failed' },
            { component: 'iam', type: 'session-retention-cleaned', customerSessions: 2, operatorSessions: 1, selectionContexts: 0 },
        ]);
        expect(lines.join('')).not.toContain('user-42');
    });

    it('skips a pass it does not hold the lease for', async () => {
        vi.useFakeTimers();
        const won = [false, true];
        let attempts = 0;
        const runOnce = vi.fn(async () => NOTHING);
        const scheduler = new SessionRetentionCleanupScheduler({ runOnce }, 10, () => undefined, {
            tryAcquire: () => won[attempts++] ?? true,
        });

        scheduler.onModuleInit();
        await vi.advanceTimersByTimeAsync(10);
        expect(runOnce).not.toHaveBeenCalled();
        await vi.advanceTimersByTimeAsync(10);
        expect(runOnce).toHaveBeenCalledTimes(1);
        await scheduler.onModuleDestroy();
    });

    it('rejects an invalid interval', () => {
        expect(() => new SessionRetentionCleanupScheduler({ runOnce: () => Promise.resolve(NOTHING) }, 0)).toThrow(RangeError);
    });
});
