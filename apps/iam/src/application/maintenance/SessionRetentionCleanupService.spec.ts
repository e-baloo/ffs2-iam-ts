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

import { describe, expect, it, vi } from 'vitest';
import { parseUnixTimestampSeconds } from '../../domain/durations/Duration';
import type { SessionRetentionMaintenancePort } from '../ports/SessionRetentionMaintenancePort';
import { SessionRetentionCleanupService } from './SessionRetentionCleanupService';

const DAY_MS = 86_400_000;
const NOW_SECONDS = 10 * 86_400;
const clock = { now: () => parseUnixTimestampSeconds(NOW_SECONDS) };

const port = (removed: { customer?: number[]; operator?: number[]; contexts?: number[] } = {}) => {
    const queues = {
        customer: [...(removed.customer ?? [])],
        operator: [...(removed.operator ?? [])],
        contexts: [...(removed.contexts ?? [])],
    };

    return {
        purgeEndedCustomerSessions: vi.fn((_notAfterMs: number, _limit: number) => queues.customer.shift() ?? 0),
        purgeEndedOperatorSessions: vi.fn((_notAfterMs: number, _limit: number) => queues.operator.shift() ?? 0),
        purgeFinishedSelectionContexts: vi.fn((_notAfterMs: number, _limit: number) => queues.contexts.shift() ?? 0),
    } satisfies SessionRetentionMaintenancePort;
};

describe('SessionRetentionCleanupService', () => {
    it('purges everything that ended at least the retention ago, with the configured batch size', async () => {
        const maintenance = port({ customer: [3], operator: [2], contexts: [1] });
        const service = new SessionRetentionCleanupService(maintenance, clock, 7 * DAY_MS, 100);

        await expect(service.runOnce()).resolves.toEqual({ customerSessions: 3, operatorSessions: 2, selectionContexts: 1 });

        const notAfterMs = NOW_SECONDS * 1_000 - 7 * DAY_MS;

        expect(maintenance.purgeEndedCustomerSessions).toHaveBeenCalledExactlyOnceWith(notAfterMs, 100);
        expect(maintenance.purgeEndedOperatorSessions).toHaveBeenCalledExactlyOnceWith(notAfterMs, 100);
        expect(maintenance.purgeFinishedSelectionContexts).toHaveBeenCalledExactlyOnceWith(notAfterMs, 100);
    });

    it('keeps draining while a batch comes back full, and stops at a short batch', async () => {
        const maintenance = port({ customer: [10, 10, 4] });
        const service = new SessionRetentionCleanupService(maintenance, clock, DAY_MS, 10);

        await expect(service.runOnce()).resolves.toMatchObject({ customerSessions: 24 });
        expect(maintenance.purgeEndedCustomerSessions).toHaveBeenCalledTimes(3);
        expect(maintenance.purgeEndedOperatorSessions).toHaveBeenCalledTimes(1);
    });

    it('bounds one pass to a fixed number of rounds so a huge backlog cannot hold the writer', async () => {
        const maintenance = port();
        maintenance.purgeEndedOperatorSessions.mockImplementation(() => 10);
        const service = new SessionRetentionCleanupService(maintenance, clock, DAY_MS, 10);

        await expect(service.runOnce()).resolves.toMatchObject({ operatorSessions: 200 });
        expect(maintenance.purgeEndedOperatorSessions).toHaveBeenCalledTimes(20);
    });

    it('does nothing while the clock is younger than the retention', async () => {
        const maintenance = port();
        const service = new SessionRetentionCleanupService(maintenance, { now: () => parseUnixTimestampSeconds(3 * 86_400) }, 7 * DAY_MS);

        await expect(service.runOnce()).resolves.toEqual({ customerSessions: 0, operatorSessions: 0, selectionContexts: 0 });
        expect(maintenance.purgeEndedCustomerSessions).not.toHaveBeenCalled();
    });

    it('propagates a storage failure so the scheduler can report it', async () => {
        const maintenance = port();
        maintenance.purgeEndedOperatorSessions.mockImplementation(() => {
            throw new Error('database detail');
        });

        await expect(new SessionRetentionCleanupService(maintenance, clock, DAY_MS).runOnce()).rejects.toThrow('database detail');
    });

    it('rejects a retention under one day and an invalid batch size', () => {
        for (const retentionMs of [DAY_MS - 1, 0, -1, 1.5, Number.NaN]) {
            expect(() => new SessionRetentionCleanupService(port(), clock, retentionMs)).toThrow(RangeError);
        }

        for (const batchSize of [0, 501, 1.5]) {
            expect(() => new SessionRetentionCleanupService(port(), clock, DAY_MS, batchSize)).toThrow(RangeError);
        }
    });
});
