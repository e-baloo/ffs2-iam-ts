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
import {
    addDuration,
    createDuration,
    DurationEvaluationError,
    isDurationElapsed,
    parseUnixTimestampSeconds,
    type Duration,
    type DurationComponents,
} from './Duration';
import { validateDurationSetting } from './DurationPolicy';

const unixSeconds = (iso: string) => parseUnixTimestampSeconds(Date.parse(iso) / 1_000);

const duration = (components: Partial<DurationComponents>): Duration =>
    createDuration({
        years: 0,
        months: 0,
        weeks: 0,
        days: 0,
        hours: 0,
        minutes: 0,
        seconds: 0,
        ...components,
    });

describe('UTC duration evaluation', () => {
    it('clamps a January month-end to the final day of the target month', () => {
        expect(new Date(addDuration(unixSeconds('2024-01-31T12:34:56Z'), duration({ months: 1 })) * 1_000).toISOString())
            .toBe('2024-02-29T12:34:56.000Z');
    });

    it('clamps leap days and applies years before months as separate stages', () => {
        const leapDay = unixSeconds('2024-02-29T23:59:58Z');

        expect(new Date(addDuration(leapDay, duration({ years: 1 })) * 1_000).toISOString()).toBe(
            '2025-02-28T23:59:58.000Z'
        );
        expect(new Date(addDuration(leapDay, duration({ years: 1, months: 1 })) * 1_000).toISOString()).toBe(
            '2025-03-28T23:59:58.000Z'
        );
    });

    it('distinguishes calendar months from time minutes and combines fixed units exactly', () => {
        const reference = unixSeconds('2024-02-01T00:00:00Z');

        expect(new Date(addDuration(reference, duration({ months: 1 })) * 1_000).toISOString()).toBe(
            '2024-03-01T00:00:00.000Z'
        );
        expect(new Date(addDuration(reference, duration({ minutes: 1 })) * 1_000).toISOString()).toBe(
            '2024-02-01T00:01:00.000Z'
        );
        expect(
            new Date(addDuration(reference, duration({ weeks: 1, days: 2, hours: 3 })) * 1_000).toISOString()
        ).toBe(
            '2024-02-10T03:00:00.000Z'
        );
    });

    it('rejects invalid, fractional, and out-of-Date-range references', () => {
        expect(() => parseUnixTimestampSeconds(1.5)).toThrow(DurationEvaluationError);
        expect(() => parseUnixTimestampSeconds(Number.MAX_SAFE_INTEGER)).toThrow(DurationEvaluationError);
        expect(() => addDuration(unixSeconds('2024-01-01T00:00:00Z'), duration({ years: 0xffff_ffff }))).toThrow(
            DurationEvaluationError
        );
        expect(() => addDuration(unixSeconds('2024-01-01T00:00:00Z'), duration({ days: 0xffff_ffff }))).toThrow(
            DurationEvaluationError
        );
    });

    it('accepts the exact Date endpoints but rejects a deadline beyond either endpoint', () => {
        const minimum = parseUnixTimestampSeconds(-8_640_000_000_000);
        const maximum = parseUnixTimestampSeconds(8_640_000_000_000);

        expect(() => addDuration(maximum, duration({ seconds: 1 }))).toThrow(DurationEvaluationError);
        expect(() => addDuration(minimum, duration({ days: 1 }))).not.toThrow();
    });

    it('checks elapsed retention at exact millisecond and calendar-month boundaries', () => {
        const now = Date.parse('2026-03-31T00:00:00.000Z');
        const februaryEnd = Date.parse('2026-02-28T00:00:00.000Z');

        expect(isDurationElapsed(februaryEnd, duration({ months: 1 }), now)).toBe(true);
        expect(isDurationElapsed(now - 30 * 86_400_000, duration({ days: 30 }), now)).toBe(true);
        expect(isDurationElapsed(now - 30 * 86_400_000 + 1, duration({ days: 30 }), now)).toBe(false);
        expect(isDurationElapsed(now + 1, duration({ days: 1 }), now)).toBe(false);
    });

    it('validates calendar-dependent caps against the same supplied reference', () => {
        const withinYear = unixSeconds('2023-03-01T00:00:00Z');
        const outsideYear = unixSeconds('2024-03-01T00:00:00Z');

        const duration366Days = duration({ days: 366 });

        expect(() => validateDurationSetting('AUDIT_RETENTION', duration366Days, withinYear)).not.toThrow();
        expect(() => validateDurationSetting('AUDIT_RETENTION', duration366Days, outsideYear)).toThrowError(
            expect.objectContaining({ setting: 'AUDIT_RETENTION', reason: 'above-maximum' })
        );
    });
});
