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

import { appendFileSync, writeFileSync } from 'node:fs';
import { cpus, totalmem } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'vitest';
import { describeStorage, loadDirectory } from './LoadFixtures';
import { formatLoadReport } from './LoadMeasurement';
import { HTTP_FULL_SCALE, httpAndGrpcThroughput } from './HttpLoadScenarios';
import { ALL_SCENARIOS, FULL_SCALE } from './LoadScenarios';

/** Runs the built bundles as real processes (`pnpm qualify:load` builds them first), so it is listed apart from the in-process scenarios. */
const HTTP_SCENARIO = Object.freeze({ name: 'httpAndGrpcThroughput', run: () => httpAndGrpcThroughput(HTTP_FULL_SCALE) });

const REPORT_PATH = process.env.IAM_LOAD_REPORT ?? join(loadDirectory(), 'ffs2-iam-load-report.md');

/** The report goes to the console and, because a test runner may swallow console output, to a file as well. */
const emit = (text: string): void => {
    console.info(text);
    appendFileSync(REPORT_PATH, `${text}\n`);
};

/**
 * Full-scale local load measurement (`pnpm qualify:load`; not part of `pnpm check`). It runs the real SQLite adapters
 * and services on disposable databases only, never a provider and never a durable database, and prints one table per
 * scenario. The numbers describe this machine and this disk; they are evidence for sizing decisions, not a promise,
 * and say nothing about HTTP, TLS, token signing or a provider. Set `IAM_LOAD_DIRECTORY` to a directory on the disk
 * you want to qualify (the app uses `synchronous = FULL`, so a RAM-backed `/tmp` would hide every fsync).
 */
describe('IAM local load qualification (full scale)', () => {
    it('prints the environment', () => {
        const [processor] = cpus();

        writeFileSync(REPORT_PATH, '');
        emit(
            [
                '# IAM local load qualification',
                `node ${process.version}, ${processor?.model ?? 'unknown CPU'} x${cpus().length}, ${Math.round(totalmem() / 2 ** 30)} GiB RAM`,
                `databases on ${describeStorage()}, synchronous = FULL, WAL, busy_timeout 5 s`,
                `scale ${JSON.stringify(FULL_SCALE)}`,
            ].join('\n')
        );
    });

    // `IAM_LOAD_ONLY=<scenario name>` reruns one scenario.
    for (const scenario of [...ALL_SCENARIOS, HTTP_SCENARIO].filter(candidate => process.env.IAM_LOAD_ONLY === undefined || candidate.name === process.env.IAM_LOAD_ONLY)) {
        it(scenario.name, async () => {
            const report = await scenario.run(FULL_SCALE);

            emit(`\n${formatLoadReport(report.title, report.results)}`);
        }, 30 * 60_000);
    }
});
