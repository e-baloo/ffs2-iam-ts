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

import type { OutboxDeliveryPort } from '../ports/OutboxDeliveryPort';
import type { OutboxPublisherPort } from '../ports/OutboxPublisherPort';

export interface OutboxRelayOptions {
    readonly batchSize: number;
    readonly leaseDurationMs: number;
    readonly maximumAttempts: number;
    readonly initialRetryDelayMs: number;
    readonly maximumRetryDelayMs: number;
}

export interface OutboxRelayClock {
    nowMs(): number;
}

export interface OutboxLeaseIdGenerator {
    next(): string;
}

export interface OutboxRelayRunResult {
    readonly claimed: number;
    readonly published: number;
    readonly loggedLocally: number;
    readonly retried: number;
    readonly quarantined: number;
    readonly leaseLost: number;
}

/** Publishes a bounded batch outside SQLite transactions, then finalizes with lease fencing. */
export class OutboxRelayService {
    constructor(
        private readonly delivery: OutboxDeliveryPort,
        private readonly publisher: OutboxPublisherPort,
        private readonly clock: OutboxRelayClock,
        private readonly leaseIds: OutboxLeaseIdGenerator,
        private readonly options: OutboxRelayOptions,
        private readonly random: () => number = Math.random
    ) {
        validateOptions(options);
    }

    async runOnce(): Promise<OutboxRelayRunResult> {
        const nowMs = this.clock.nowMs();
        validateTimestamp(nowMs);
        const leaseOwner = this.leaseIds.next();
        const events = this.delivery.claimBatch({
            nowMs,
            leaseExpiresAtMs: nowMs + this.options.leaseDurationMs,
            leaseOwner,
            limit: this.options.batchSize,
        });
        let published = 0;
        let loggedLocally = 0;
        let retried = 0;
        let quarantined = 0;
        let leaseLost = 0;

        for (const event of events) {
            try {
                const receipt = await this.publisher.publish(event);

                if (receipt.durability === 'local-only') {
                    // A local console log is useful for development, but is not durable export evidence.
                    loggedLocally += 1;
                    continue;
                }

                if (this.delivery.markPublished(event.eventId, event.leaseOwner, this.clock.nowMs())) {
                    published += 1;
                } else {
                    leaseLost += 1;
                }
            } catch {
                const failedAtMs = this.clock.nowMs();
                validateTimestamp(failedAtMs);
                const attempt = event.retryCount + 1;
                const shouldQuarantine = attempt >= this.options.maximumAttempts;
                const retryAtMs = shouldQuarantine
                    ? failedAtMs
                    : failedAtMs + this.retryDelayMs(attempt);
                const recorded = this.delivery.recordFailure({
                    eventId: event.eventId,
                    leaseOwner: event.leaseOwner,
                    nowMs: failedAtMs,
                    nextAttemptAtMs: retryAtMs,
                    quarantine: shouldQuarantine,
                    safeErrorCode: 'outbox-publish-failed',
                });

                if (!recorded) {
                    leaseLost += 1;
                } else if (shouldQuarantine) {
                    quarantined += 1;
                } else {
                    retried += 1;
                }
            }
        }

        return Object.freeze({
            claimed: events.length,
            published,
            loggedLocally,
            retried,
            quarantined,
            leaseLost,
        });
    }

    private retryDelayMs(attempt: number): number {
        const randomValue = this.random();

        if (!Number.isFinite(randomValue) || randomValue < 0 || randomValue >= 1) {
            throw new RangeError('Outbox retry jitter source is invalid.');
        }

        const exponentialDelay = Math.min(
            this.options.maximumRetryDelayMs,
            this.options.initialRetryDelayMs * 2 ** Math.min(attempt - 1, 52)
        );
        const jitteredDelay = exponentialDelay * (0.5 + randomValue * 0.5);

        return Math.max(1, Math.floor(jitteredDelay));
    }
}

const validateOptions = (options: OutboxRelayOptions): void => {
    if (
        !Number.isSafeInteger(options.batchSize) ||
        options.batchSize < 1 ||
        !Number.isSafeInteger(options.leaseDurationMs) ||
        options.leaseDurationMs < 1 ||
        !Number.isSafeInteger(options.maximumAttempts) ||
        options.maximumAttempts < 1 ||
        !Number.isSafeInteger(options.initialRetryDelayMs) ||
        options.initialRetryDelayMs < 1 ||
        !Number.isSafeInteger(options.maximumRetryDelayMs) ||
        options.maximumRetryDelayMs < options.initialRetryDelayMs
    ) {
        throw new RangeError('Outbox relay options are invalid.');
    }
};

const validateTimestamp = (timestamp: number): void => {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
        throw new RangeError('Outbox relay clock value is invalid.');
    }
};
