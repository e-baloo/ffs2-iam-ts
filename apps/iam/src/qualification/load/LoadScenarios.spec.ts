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
import { ALL_SCENARIOS, SMOKE_SCALE } from './LoadScenarios';
import { formatLoadReport, summarize } from './LoadMeasurement';

/**
 * The load scenarios at a tiny scale: they prove each scenario is correct (rows land, nothing is half-written,
 * cleanups remove exactly what they should) without asserting any speed, so they cannot flake with the machine.
 * The measurement itself is `pnpm qualify:load`, which runs the same scenarios at full scale.
 */
describe('load qualification scenarios (smoke scale, correctness only)', () => {
    for (const scenario of ALL_SCENARIOS) {
        it(`runs ${scenario.name} and keeps every integrity check`, async () => {
            const report = await scenario.run(SMOKE_SCALE);

            expect(report.results.length).toBeGreaterThan(0);

            for (const result of report.results) {
                expect(result.operations, result.label).toBeGreaterThan(0);
                expect(result.elapsedMs, result.label).toBeGreaterThanOrEqual(0);
            }
        }, 60_000);
    }

    it('summarizes latencies into percentiles and prints an aligned table', () => {
        const result = summarize('series', [5, 1, 3, 2, 4, 10, 9, 8, 7, 6], 100, 'note');

        expect(result).toMatchObject({ operations: 10, elapsedMs: 100, operationsPerSecond: 100, p50Ms: 5, p95Ms: 10, maxMs: 10 });
        expect(formatLoadReport('Title', [result])).toContain('series');
        expect(summarize('empty', [], 0)).toMatchObject({ operations: 0, operationsPerSecond: 0, maxMs: 0 });
    });
});
