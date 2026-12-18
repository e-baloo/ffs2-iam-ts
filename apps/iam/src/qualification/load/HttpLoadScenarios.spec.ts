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
import { HTTP_SMOKE_SCALE, httpAndGrpcThroughput, httpLoadBundlesExist } from './HttpLoadScenarios';

/**
 * The HTTP/gRPC scenario at a tiny scale: it proves the harness works (the three bundles start, every request is
 * answered correctly) without asserting any speed. It starts the built bundles, which `pnpm check` has not built yet
 * when it runs the tests and which may be stale, so it only runs on request: `IAM_LOAD_HTTP_SMOKE=1 pnpm --filter
 * @ffs2/iam build && IAM_LOAD_HTTP_SMOKE=1 pnpm --filter @ffs2/iam exec vitest run src/qualification/load/HttpLoadScenarios.spec.ts`.
 */
describe.skipIf(process.env.IAM_LOAD_HTTP_SMOKE !== '1')('HTTP and gRPC load scenario (smoke scale, correctness only)', () => {
    it('starts the bundles and answers every request correctly', async () => {
        expect(httpLoadBundlesExist()).toBe(true);

        const report = await httpAndGrpcThroughput(HTTP_SMOKE_SCALE);

        expect(report.results.length).toBeGreaterThan(10);

        for (const result of report.results) {
            expect(result.operations, result.label).toBeGreaterThan(0);
        }
    }, 120_000);
});
