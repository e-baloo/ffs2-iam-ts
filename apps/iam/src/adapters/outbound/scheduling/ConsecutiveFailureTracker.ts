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

/** A scheduler that fails this many cycles in a row is no longer healthy; the next success restores it. */
export const SCHEDULER_UNHEALTHY_AFTER_FAILURES = 3;

/**
 * Counts consecutive failed cycles of one scheduler for readiness (ADR-102). A cycle that did not run because
 * another worker held the lease is neither a success nor a failure and leaves the count untouched.
 */
export class ConsecutiveFailureTracker {
    private failures = 0;

    recordSuccess(): void {
        this.failures = 0;
    }

    recordFailure(): void {
        this.failures = Math.min(this.failures + 1, SCHEDULER_UNHEALTHY_AFTER_FAILURES);
    }

    get healthy(): boolean {
        return this.failures < SCHEDULER_UNHEALTHY_AFTER_FAILURES;
    }
}
