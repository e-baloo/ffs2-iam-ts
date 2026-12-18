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

/** One measured series: how many operations ran, how long they took in total and their per-operation latency. */
export type LoadResult = Readonly<{
    label: string;
    operations: number;
    elapsedMs: number;
    operationsPerSecond: number;
    p50Ms: number;
    p95Ms: number;
    p99Ms: number;
    maxMs: number;
    /** Facts about the run that are not a latency: batch size, rows removed, busy errors, and so on. */
    notes?: string;
}>;

const percentile = (sorted: readonly number[], fraction: number): number =>
    sorted.length === 0 ? 0 : (sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * fraction) - 1)] as number);

/** Summarizes already-collected latencies; `elapsedMs` is the wall-clock time of the whole series. */
export const summarize = (label: string, latenciesMs: readonly number[], elapsedMs: number, notes?: string): LoadResult => {
    const sorted = [...latenciesMs].sort((a, b) => a - b);

    return Object.freeze({
        label,
        operations: latenciesMs.length,
        elapsedMs: round(elapsedMs),
        operationsPerSecond: elapsedMs === 0 ? 0 : round((latenciesMs.length / elapsedMs) * 1_000),
        p50Ms: round(percentile(sorted, 0.5)),
        p95Ms: round(percentile(sorted, 0.95)),
        p99Ms: round(percentile(sorted, 0.99)),
        maxMs: round(sorted.at(-1) ?? 0),
        ...(notes === undefined ? {} : { notes }),
    });
};

const round = (value: number): number => Math.round(value * 100) / 100;

/** Runs `operation` once per index, timing each call (a promise is awaited), and summarizes the series. */
export const measure = async (
    label: string,
    count: number,
    operation: (index: number) => unknown,
    notes?: string
): Promise<LoadResult> => {
    const latencies: number[] = [];
    const startedAt = performance.now();

    for (let index = 0; index < count; index += 1) {
        const operationStartedAt = performance.now();

        await operation(index);
        latencies.push(performance.now() - operationStartedAt);
    }

    return summarize(label, latencies, performance.now() - startedAt, notes);
};

/**
 * Runs `total` operations with at most `concurrency` in flight and summarizes them. Each of the `concurrency` slots
 * takes the next index when it finishes its previous operation, so a slot never overlaps itself and `slot` can name
 * per-caller state (one session per slot, for example). Latency is per operation; the throughput is the wall clock.
 */
export const measureConcurrent = async (
    label: string,
    total: number,
    concurrency: number,
    operation: (slot: number, index: number) => Promise<unknown>,
    notes?: string
): Promise<LoadResult> => {
    const latencies: number[] = [];
    const startedAt = performance.now();
    let next = 0;

    await Promise.all(
        Array.from({ length: concurrency }, async (_, slot) => {
            for (let index = next++; index < total; index = next++) {
                const operationStartedAt = performance.now();

                await operation(slot, index);
                latencies.push(performance.now() - operationStartedAt);
            }
        })
    );

    return summarize(label, latencies, performance.now() - startedAt, notes);
};

/** Times one call that processes `count` units itself (a bulk purge, a relay pass); latency is per call. */
export const measureBulk = async (label: string, count: number, run: () => unknown, notes?: string): Promise<LoadResult> => {
    const startedAt = performance.now();

    await run();

    const elapsedMs = performance.now() - startedAt;

    return Object.freeze({
        label,
        operations: count,
        elapsedMs: round(elapsedMs),
        operationsPerSecond: elapsedMs === 0 ? 0 : round((count / elapsedMs) * 1_000),
        p50Ms: round(elapsedMs),
        p95Ms: round(elapsedMs),
        p99Ms: round(elapsedMs),
        maxMs: round(elapsedMs),
        ...(notes === undefined ? {} : { notes }),
    });
};

export class LoadCheckError extends Error {
    constructor(message: string) {
        super(`Load qualification check failed: ${message}`);
        this.name = 'LoadCheckError';
    }
}

/** A correctness check inside a scenario: speed means nothing if the answers are wrong. */
export const check = (condition: boolean, message: string): void => {
    if (!condition) {
        throw new LoadCheckError(message);
    }
};

export const formatLoadReport = (title: string, results: readonly LoadResult[]): string => {
    const header = ['series', 'ops', 'total ms', 'ops/s', 'p50 ms', 'p95 ms', 'p99 ms', 'max ms', 'notes'];
    const rows = results.map(result => [
        result.label,
        String(result.operations),
        String(result.elapsedMs),
        String(result.operationsPerSecond),
        String(result.p50Ms),
        String(result.p95Ms),
        String(result.p99Ms),
        String(result.maxMs),
        result.notes ?? '',
    ]);
    const widths = header.map((cell, column) => Math.max(cell.length, ...rows.map(row => (row[column] as string).length)));
    const line = (cells: readonly string[]) => cells.map((cell, column) => cell.padEnd(widths[column] as number)).join('  ').trimEnd();

    return [`## ${title}`, line(header), line(widths.map(width => '-'.repeat(width))), ...rows.map(line)].join('\n');
};
