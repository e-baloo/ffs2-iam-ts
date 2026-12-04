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

import { describe, expect, it } from 'vitest';
import type { LeasedOutboxEvent, OutboxClaimRequest, OutboxFailureUpdate } from '../ports/OutboxDeliveryPort';
import type { OutboxPublisherPort } from '../ports/OutboxPublisherPort';
import { OutboxRelayService, type OutboxRelayClock } from './OutboxRelayService';

const options = {
    batchSize: 10,
    leaseDurationMs: 1_000,
    maximumAttempts: 3,
    initialRetryDelayMs: 100,
    maximumRetryDelayMs: 500,
};

describe('outbox relay', () => {
    it('waits for a durable publisher receipt before marking a leased event published', async () => {
        const event = leasedEvent('event-1');
        let acknowledgementReceived = false;
        const service = createRelay({
            events: [event],
            publisher: {
                publish: async () => {
                    acknowledgementReceived = true;
                    return { durability: 'durable' };
                },
            },
            markPublished: () => acknowledgementReceived,
        });

        await expect(service.runOnce()).resolves.toEqual({
            claimed: 1,
            published: 1,
            loggedLocally: 0,
            retried: 0,
            quarantined: 0,
            leaseLost: 0,
        });
        expect(acknowledgementReceived).toBe(true);
    });

    it('records only a safe failure code and schedules bounded-jitter retry', async () => {
        let failureUpdate: OutboxFailureUpdate | undefined;
        const service = createRelay({
            events: [leasedEvent('event-1')],
            publisher: {
                publish: async () => {
                    throw new Error('URL may contain credentials');
                },
            },
            recordFailure: update => {
                failureUpdate = update;
                return true;
            },
            random: () => 0.5,
        });

        await expect(service.runOnce()).resolves.toEqual({
            claimed: 1,
            published: 0,
            loggedLocally: 0,
            retried: 1,
            quarantined: 0,
            leaseLost: 0,
        });
        expect(failureUpdate).toEqual({
            eventId: 'event-1',
            leaseOwner: 'lease-1',
            nowMs: 1_010,
            nextAttemptAtMs: 1_085,
            quarantine: false,
            safeErrorCode: 'outbox-publish-failed',
        });
    });

    it('quarantines after the configured maximum attempts without deleting the event', async () => {
        let failureUpdate: OutboxFailureUpdate | undefined;
        const service = createRelay({
            events: [leasedEvent('event-1', 2)],
            publisher: { publish: async () => Promise.reject(new Error('failed')) },
            recordFailure: update => {
                failureUpdate = update;
                return true;
            },
        });

        await expect(service.runOnce()).resolves.toMatchObject({ quarantined: 1, retried: 0 });
        expect(failureUpdate?.quarantine).toBe(true);
        expect(failureUpdate?.nextAttemptAtMs).toBe(1_010);
    });

    it('reports lease loss if another worker fenced the event while publishing', async () => {
        const service = createRelay({
            events: [leasedEvent('event-1')],
            publisher: { publish: async () => ({ durability: 'durable' }) },
            markPublished: () => false,
        });

        await expect(service.runOnce()).resolves.toMatchObject({ published: 0, leaseLost: 1 });
    });

    it('logs locally without marking the outbox event durably published', async () => {
        let markedPublished = false;
        const service = createRelay({
            events: [leasedEvent('event-local')],
            publisher: { publish: async () => ({ durability: 'local-only' }) },
            markPublished: () => {
                markedPublished = true;
                return true;
            },
        });

        await expect(service.runOnce()).resolves.toEqual({
            claimed: 1,
            published: 0,
            loggedLocally: 1,
            retried: 0,
            quarantined: 0,
            leaseLost: 0,
        });
        expect(markedPublished).toBe(false);
    });

    it('rejects invalid retry timing instead of silently scheduling unbounded work', () => {
        expect(
            () =>
                createRelay({
                    events: [],
                    options: { ...options, maximumAttempts: 0 },
                })
        ).toThrow('Outbox relay options are invalid.');
    });
});

interface RelayOverrides {
    readonly events: readonly LeasedOutboxEvent[];
    readonly publisher?: Pick<OutboxPublisherPort, 'publish'>;
    readonly markPublished?: (eventId: string, leaseOwner: string, publishedAtMs: number) => boolean;
    readonly recordFailure?: (update: OutboxFailureUpdate) => boolean;
    readonly options?: typeof options;
    readonly random?: () => number;
}

const createRelay = (overrides: RelayOverrides): OutboxRelayService => {
    const clockValues = [1_000, 1_010];
    let currentClockIndex = 0;
    const clock: OutboxRelayClock = {
        nowMs: () => {
            const value = clockValues[currentClockIndex] ?? 1_010;
            currentClockIndex += 1;
            return value;
        },
    };

    return new OutboxRelayService(
        {
            claimBatch: (_request: OutboxClaimRequest) => overrides.events,
            markPublished: overrides.markPublished ?? (() => true),
            recordFailure: overrides.recordFailure ?? (() => true),
        },
        overrides.publisher ?? { publish: async () => ({ durability: 'durable' }) },
        clock,
        { next: () => 'lease-1' },
        overrides.options ?? options,
        overrides.random
    );
};

const leasedEvent = (eventId: string, retryCount = 0): LeasedOutboxEvent => ({
    eventId,
    schemaVersion: 1,
    payloadJson: JSON.stringify({ eventId }),
    retryCount,
    leaseOwner: 'lease-1',
});
