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

import { parse as parseIsoDuration, pattern as iso8601DurationPattern } from 'iso8601-duration';
import type { DurationParserPort } from '../../../application/ports/DurationParserPort';
import {
    createDuration,
    DurationComponentsSchema,
    DurationParseError,
    type Duration,
    type DurationComponents,
} from '../../../domain/durations/Duration';

/** Uses the ISO library for syntax extraction, then enforces the approved IAM subset. */
export class Iso8601DurationParserAdapter implements DurationParserPort {
    parse(raw: string): Duration {
        const match = iso8601DurationPattern.exec(raw);

        // The dependency pattern is not anchored; require a full-string match.
        if (
            match === null ||
            match.index !== 0 ||
            match[0] !== raw ||
            raw.endsWith('T') ||
            raw.includes('.') ||
            raw.includes(',')
        ) {
            throw new DurationParseError('syntax');
        }

        let parsed: ReturnType<typeof parseIsoDuration>;

        try {
            parsed = parseIsoDuration(raw);
        } catch {
            throw new DurationParseError('syntax');
        }

        const components: DurationComponents = {
            years: parsed.years ?? 0,
            months: parsed.months ?? 0,
            weeks: parsed.weeks ?? 0,
            days: parsed.days ?? 0,
            hours: parsed.hours ?? 0,
            minutes: parsed.minutes ?? 0,
            seconds: parsed.seconds ?? 0,
        };

        const parsedComponents = DurationComponentsSchema.safeParse(components);

        if (!parsedComponents.success) {
            throw new DurationParseError('syntax');
        }

        return createDuration(parsedComponents.data);
    }
}
