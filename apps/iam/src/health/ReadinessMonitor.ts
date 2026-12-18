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

export type ReadinessCheck = Readonly<{
    /** A fixed label for the journal; never shown to the caller of the probe. */
    name: string;
    isReady(): boolean;
}>;

/**
 * What `/health/ready` answers with (ADR-102): ready only while every check of the process role passes. A check
 * that throws counts as failing. The probe is public and reveals nothing, so the failing check is not in the
 * response; it is written to the journal once each time the overall state changes, never once per probe.
 */
export class ReadinessMonitor {
    private ready = true;

    constructor(
        private readonly checks: readonly ReadinessCheck[],
        private readonly write: (line: string) => void = line => process.stderr.write(`${line}\n`)
    ) {}

    evaluate(): boolean {
        const failing = this.checks.filter(check => !passes(check)).map(check => check.name);
        const ready = failing.length === 0;

        if (ready !== this.ready) {
            this.ready = ready;

            try {
                this.write(JSON.stringify({ component: 'iam', type: 'readiness-changed', ready, failing }));
            } catch {
                // Diagnostics are best effort and never change the answer.
            }
        }

        return ready;
    }
}

const passes = (check: ReadinessCheck): boolean => {
    try {
        return check.isReady();
    } catch {
        return false;
    }
};
