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

import type { Counter, Histogram, Meter } from '@opentelemetry/api';
import { InMemoryAuditWriteMetricsAdapter } from './InMemoryAuditWriteMetricsAdapter';

/** Adds low-cardinality OpenTelemetry measurements while preserving local snapshots for tests. */
export class OpenTelemetryAuditWriteMetricsAdapter extends InMemoryAuditWriteMetricsAdapter {
    private readonly writes: Counter;
    private readonly duration: Histogram;

    constructor(meter: Meter) {
        super();
        this.writes = meter.createCounter('iam.audit.transaction.count', {
            description: 'Number of audited transactions committed or rolled back.',
            unit: '{transaction}',
        });
        this.duration = meter.createHistogram('iam.audit.transaction.duration', {
            description: 'Duration of audited transactions.',
            unit: 'ms',
        });
    }

    override recordWrite(durationMs: number, succeeded: boolean): void {
        super.recordWrite(durationMs, succeeded);

        if (!Number.isFinite(durationMs) || durationMs < 0) {
            return;
        }

        const outcome = succeeded ? 'success' : 'failure';
        this.writes.add(1, { outcome });
        this.duration.record(durationMs, { outcome });
    }
}
