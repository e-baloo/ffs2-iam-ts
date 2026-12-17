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
import type { ProviderAccountStatusSynchronizationResult } from '../../../application/maintenance/SynchronizeProviderAccountStatusService';
import { ProviderAccountStatusSynchronizationScheduler } from './ProviderAccountStatusSynchronizationScheduler';

const RESULT: ProviderAccountStatusSynchronizationResult = Object.freeze({
    scanned: 3,
    disabled: 0,
    suspended: 0,
    deferred: 0,
    inconclusive: 0,
    stale: 0,
});

afterEach(() => {
    vi.useRealTimers();
});

describe('ProviderAccountStatusSynchronizationScheduler', () => {
    it('runs a cycle per interval, never overlapping, and stops cleanly on destroy', async () => {
        vi.useFakeTimers();
        let active = 0;
        let maxActive = 0;
        let runs = 0;
        const scheduler = new ProviderAccountStatusSynchronizationScheduler(
            {
                runOnce: async () => {
                    runs += 1;
                    active += 1;
                    maxActive = Math.max(maxActive, active);
                    await new Promise(resolve => setTimeout(resolve, 250)); // slower than the interval
                    active -= 1;

                    return RESULT;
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

    it('survives a failing cycle and logs only counts or a generic failure, never details', async () => {
        vi.useFakeTimers();
        const lines: string[] = [];
        const outcomes: (() => ProviderAccountStatusSynchronizationResult)[] = [
            () => {
                throw new Error('secret-bearing detail user-42');
            },
            () => ({ ...RESULT, suspended: 1, disabled: 1 }),
            () => RESULT,
        ];
        let call = 0;
        const scheduler = new ProviderAccountStatusSynchronizationScheduler(
            { runOnce: () => Promise.resolve().then(() => outcomes[call++ % 3]!()) },
            10,
            line => lines.push(line)
        );

        scheduler.onModuleInit();
        await vi.advanceTimersByTimeAsync(35);
        await scheduler.onModuleDestroy();

        expect(call).toBe(3);
        expect(lines.map(line => JSON.parse(line) as Record<string, unknown>)).toEqual([
            { component: 'iam', type: 'provider-account-status-synchronization-failed' },
            { component: 'iam', type: 'provider-account-status-synchronized', scanned: 3, disabled: 1, suspended: 1, deferred: 0, inconclusive: 0, stale: 0 },
        ]);
        expect(lines.join('')).not.toContain('user-42');
    });

    it('rejects an invalid interval', () => {
        expect(() => new ProviderAccountStatusSynchronizationScheduler({ runOnce: () => Promise.resolve(RESULT) }, 0)).toThrow(RangeError);
    });
});
