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
import { Iso8601DurationParserAdapter } from '../../adapters/outbound/durations/Iso8601DurationParserAdapter';
import { DefaultConfigAdapter } from '../../adapters/outbound/config/DefaultConfigAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import type { AuditRetentionMaintenancePort, PublishedAuditCandidate } from '../ports/AuditRetentionMaintenancePort';
import type { ClockPort } from '../ports/ClockPort';
import type {
    AuditConfigKey,
    CommonConfigScope,
    ConfigNamespace,
    ConfigScope,
    CustomerConfigPort,
    CustomerConfigScope,
    IamConfigKey,
} from '../ports/CustomerConfigPort';
import { AuditRetentionCleanupService } from './AuditRetentionCleanupService';

const nowMs = Date.parse('2026-03-31T00:00:00.000Z');
const clock: ClockPort = { now: () => parseUnixTimestampSeconds(nowMs / 1_000) };

describe('audit retention cleanup service', () => {
    it('uses the single global default policy and preserves the millisecond retention boundary', async () => {
        const maintenance = new RecordingMaintenance([
            candidate('exactly-thirty-days', nowMs - 30 * 86_400_000),
            candidate('one-ms-younger', nowMs - 30 * 86_400_000 + 1),
            candidate('less-than-one-day', nowMs - 86_400_000 + 1),
        ]);
        const service = new AuditRetentionCleanupService(
            new DefaultConfigAdapter(),
            new Iso8601DurationParserAdapter(),
            maintenance,
            clock
        );

        await expect(service.runOnce()).resolves.toEqual({ scanned: 2, eligible: 1, deleted: 1 });
        expect(maintenance.lastQuery).toEqual({ notAfterMs: nowMs - 86_400_000, limit: 250 });
        expect(maintenance.deletedIds).toEqual(['exactly-thirty-days']);
    });

    it('applies UTC calendar-month retention and performs exactly one common configuration lookup', async () => {
        const config = new RecordingConfigPort('P1M');
        const maintenance = new RecordingMaintenance([
            candidate('february-month-end', Date.parse('2026-02-28T00:00:00.000Z')),
            candidate('march-first', Date.parse('2026-03-01T00:00:00.000Z')),
        ]);
        const service = new AuditRetentionCleanupService(
            config,
            new Iso8601DurationParserAdapter(),
            maintenance,
            clock
        );

        await expect(service.runOnce()).resolves.toEqual({ scanned: 2, eligible: 1, deleted: 1 });
        expect(maintenance.deletedIds).toEqual(['february-month-end']);
        expect(config.calls).toEqual([
            {
                scope: { kind: 'common' },
                namespace: 'bc-audit',
                key: 'AUDIT_RETENTION',
                defaultValue: 'P30D',
            },
        ]);
    });

    it('validates bounded batch size before any configuration or storage operation', () => {
        const maintenance = new RecordingMaintenance([]);

        expect(
            () =>
                new AuditRetentionCleanupService(
                    new DefaultConfigAdapter(),
                    new Iso8601DurationParserAdapter(),
                    maintenance,
                    clock,
                    501
                )
        ).toThrow('Audit retention cleanup batch size is invalid.');
        expect(maintenance.lastQuery).toBeUndefined();
    });
});

class RecordingMaintenance implements AuditRetentionMaintenancePort {
    lastQuery?: { readonly notAfterMs: number; readonly limit: number };
    deletedIds: readonly string[] = [];

    constructor(private readonly candidates: readonly PublishedAuditCandidate[]) {}

    listPublishedCandidates(notAfterMs: number, limit: number): readonly PublishedAuditCandidate[] {
        this.lastQuery = { notAfterMs, limit };

        return this.candidates.filter(candidate => candidate.occurredAtMs <= notAfterMs).slice(0, limit);
    }

    deletePublishedEvidence(eventIds: readonly string[]): number {
        this.deletedIds = [...eventIds];

        return eventIds.length;
    }
}

type RecordedConfigCall = Readonly<{
    scope: ConfigScope;
    namespace: ConfigNamespace;
    key: IamConfigKey | AuditConfigKey;
    defaultValue: string;
}>;

class RecordingConfigPort implements CustomerConfigPort {
    readonly calls: RecordedConfigCall[] = [];

    constructor(private readonly value: string) {}

    getConfig(
        scope: CustomerConfigScope,
        namespace: 'bc-iam',
        key: IamConfigKey,
        defaultValue: string
    ): Promise<string>;
    getConfig(
        scope: CommonConfigScope,
        namespace: 'bc-audit',
        key: 'AUDIT_RETENTION',
        defaultValue: string
    ): Promise<string>;
    async getConfig(
        scope: ConfigScope,
        namespace: ConfigNamespace,
        key: IamConfigKey | AuditConfigKey,
        defaultValue: string
    ): Promise<string> {
        this.calls.push({ scope, namespace, key, defaultValue });

        return this.value;
    }
}

const candidate = (eventId: string, occurredAtMs: number): PublishedAuditCandidate => ({
    eventId,
    occurredAtMs,
});

describe('audit retention cleanup drain', () => {
    const old = (index: number) => candidate(`old-${index}`, nowMs - 40 * 86_400_000 + index);

    class StatefulMaintenance implements AuditRetentionMaintenancePort {
        calls = 0;

        constructor(private remaining: PublishedAuditCandidate[]) {}

        listPublishedCandidates(notAfterMs: number, limit: number): readonly PublishedAuditCandidate[] {
            this.calls += 1;

            return this.remaining.filter(entry => entry.occurredAtMs <= notAfterMs).slice(0, limit);
        }

        deletePublishedEvidence(eventIds: readonly string[]): number {
            this.remaining = this.remaining.filter(entry => !eventIds.includes(entry.eventId));

            return eventIds.length;
        }
    }

    const service = (maintenance: AuditRetentionMaintenancePort, batchSize: number) =>
        new AuditRetentionCleanupService(new DefaultConfigAdapter(), new Iso8601DurationParserAdapter(), maintenance, clock, batchSize);

    it('keeps passing while a batch is full of eligible evidence and sums the counts', async () => {
        const maintenance = new StatefulMaintenance(Array.from({ length: 25 }, (_, index) => old(index)));

        await expect(service(maintenance, 10).drain()).resolves.toEqual({ scanned: 25, eligible: 25, deleted: 25 });
        expect(maintenance.calls).toBe(3);
    });

    it('stops after one pass when nothing is eligible and bounds the number of rounds', async () => {
        const young = new StatefulMaintenance([candidate('young', nowMs - 2 * 86_400_000)]);

        await expect(service(young, 10).drain()).resolves.toEqual({ scanned: 1, eligible: 0, deleted: 0 });
        expect(young.calls).toBe(1);

        const huge = new StatefulMaintenance(Array.from({ length: 500 }, (_, index) => old(index)));

        await expect(service(huge, 10).drain()).resolves.toMatchObject({ deleted: 200 });
        expect(huge.calls).toBe(20);
    });
});
