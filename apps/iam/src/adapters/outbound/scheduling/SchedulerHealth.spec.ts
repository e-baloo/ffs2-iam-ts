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
import { AuditRetentionCleanupScheduler } from './AuditRetentionCleanupScheduler';
import { ConsecutiveFailureTracker, SCHEDULER_UNHEALTHY_AFTER_FAILURES } from './ConsecutiveFailureTracker';
import { ProviderAccountStatusSynchronizationScheduler } from './ProviderAccountStatusSynchronizationScheduler';
import { SessionRetentionCleanupScheduler } from './SessionRetentionCleanupScheduler';

afterEach(() => {
    vi.useRealTimers();
});

describe('ConsecutiveFailureTracker', () => {
    it('turns unhealthy after three failures in a row and recovers on the next success', () => {
        const tracker = new ConsecutiveFailureTracker();

        expect(SCHEDULER_UNHEALTHY_AFTER_FAILURES).toBe(3);
        tracker.recordFailure();
        tracker.recordFailure();
        expect(tracker.healthy).toBe(true);
        tracker.recordSuccess();
        tracker.recordFailure();
        tracker.recordFailure();
        expect(tracker.healthy).toBe(true);
        tracker.recordFailure();
        tracker.recordFailure();
        expect(tracker.healthy).toBe(false);
        tracker.recordSuccess();
        expect(tracker.healthy).toBe(true);
    });
});

type Outcome = 'fail' | 'succeed';

/** Runs one scheduler through the outcomes, one cycle per 10 ms, and reports `healthy` after each cycle. */
const healthAfterEach = async (
    make: (run: () => Promise<unknown>, lease?: { tryAcquire(): boolean }) => { healthy: boolean; onModuleInit(): void; onModuleDestroy(): Promise<void> },
    outcomes: readonly (Outcome | 'no-lease')[]
): Promise<boolean[]> => {
    vi.useFakeTimers();

    let cycle = 0;
    const scheduler = make(
        async () => {
            const outcome = outcomes[cycle++];

            if (outcome === 'fail') {
                throw new Error('storage unavailable');
            }

            return { customerSessions: 0, operatorSessions: 0, selectionContexts: 0, scanned: 0, eligible: 0, deleted: 0, suspended: 0, deferred: 0, stale: 0 };
        },
        { tryAcquire: () => outcomes[cycle] !== 'no-lease' || (cycle++, false) }
    );
    const observed: boolean[] = [];

    scheduler.onModuleInit();

    for (let index = 0; index < outcomes.length; index += 1) {
        await vi.advanceTimersByTimeAsync(10);
        observed.push(scheduler.healthy);
    }

    const destroyed = scheduler.onModuleDestroy();

    await vi.advanceTimersByTimeAsync(10);
    await destroyed;

    return observed;
};

describe('scheduler health for readiness (ADR-102)', () => {
    const schedulers = {
        'session cleanup': (run: () => Promise<unknown>, lease?: { tryAcquire(): boolean }) =>
            new SessionRetentionCleanupScheduler({ runOnce: run as never }, 10, () => undefined, lease),
        'audit cleanup': (run: () => Promise<unknown>, lease?: { tryAcquire(): boolean }) =>
            new AuditRetentionCleanupScheduler({ drain: run as never }, 10, () => undefined, lease),
        'provider status synchronization': (run: () => Promise<unknown>) =>
            new ProviderAccountStatusSynchronizationScheduler({ runOnce: run as never }, 10, () => undefined),
    };

    for (const [label, make] of Object.entries(schedulers)) {
        it(`${label}: unhealthy after three failed cycles in a row, healthy again after a success`, async () => {
            expect(await healthAfterEach(make, ['fail', 'fail', 'succeed', 'fail', 'fail', 'fail', 'succeed'])).toEqual([
                true,
                true,
                true,
                true,
                true,
                false,
                true,
            ]);
        });
    }

    it('does not count a cycle that lost the lease as a success or a failure', async () => {
        expect(
            await healthAfterEach(schedulers['session cleanup'], ['fail', 'fail', 'no-lease', 'fail', 'succeed'])
        ).toEqual([true, true, true, false, true]);
    });
});
