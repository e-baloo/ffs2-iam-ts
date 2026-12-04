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
    DurationEvaluationError,
    DurationParseError,
    parseDuration,
    parseUnixTimestampSeconds,
} from './Duration';
import { validateDurationSetting } from './DurationPolicy';

const unixSeconds = (iso: string) => parseUnixTimestampSeconds(Date.parse(iso) / 1_000);

describe('integer ISO-8601 duration grammar', () => {
    it('accepts the ordered integer profile, including combinable weeks and zero components', () => {
        expect(parseDuration('P1W2DT3H')).toMatchObject({
            years: 0,
            months: 0,
            weeks: 1,
            days: 2,
            hours: 3,
            minutes: 0,
            seconds: 0,
        });
        expect(parseDuration('P0001Y0M')).toMatchObject({ years: 1, months: 0 });
        expect(parseDuration('PT4294967295S').seconds).toBe(0xffff_ffff);
    });

    it.each([
        '',
        'PT',
        'P',
        'P0D',
        'P1.5D',
        'P-1D',
        'P+1D',
        'p1d',
        ' P1D',
        'P1D ',
        'P1DT',
        'P1DT1D',
        'P1D1Y',
        'P1M1Y',
        'P1W1M',
        'PT1S1M',
        'PT1H1H',
        'P1DT1T1H',
        'P1Dgarbage',
    ])('rejects invalid duration syntax %j without including it in the error', value => {
        expect(() => parseDuration(value)).toThrow(DurationParseError);

        try {
            parseDuration(value);
        } catch (error) {
            expect((error as Error).message).not.toContain(value === '' ? 'P' : value);
        }
    });

    it('rejects numeric components above the unsigned 32-bit bound', () => {
        expect(() => parseDuration('P4294967296D')).toThrowError(
            expect.objectContaining({ reason: 'component-overflow' })
        );
    });
});

describe('UTC duration evaluation', () => {
    it('clamps a January month-end to the final day of the target month', () => {
        expect(new Date(addDuration(unixSeconds('2024-01-31T12:34:56Z'), parseDuration('P1M')) * 1_000).toISOString())
            .toBe('2024-02-29T12:34:56.000Z');
    });

    it('clamps leap days and applies years before months as separate stages', () => {
        const leapDay = unixSeconds('2024-02-29T23:59:58Z');

        expect(new Date(addDuration(leapDay, parseDuration('P1Y')) * 1_000).toISOString()).toBe(
            '2025-02-28T23:59:58.000Z'
        );
        expect(new Date(addDuration(leapDay, parseDuration('P1Y1M')) * 1_000).toISOString()).toBe(
            '2025-03-28T23:59:58.000Z'
        );
    });

    it('distinguishes calendar months from time minutes and combines fixed units exactly', () => {
        const reference = unixSeconds('2024-02-01T00:00:00Z');

        expect(new Date(addDuration(reference, parseDuration('P1M')) * 1_000).toISOString()).toBe(
            '2024-03-01T00:00:00.000Z'
        );
        expect(new Date(addDuration(reference, parseDuration('PT1M')) * 1_000).toISOString()).toBe(
            '2024-02-01T00:01:00.000Z'
        );
        expect(new Date(addDuration(reference, parseDuration('P1W2DT3H')) * 1_000).toISOString()).toBe(
            '2024-02-10T03:00:00.000Z'
        );
    });

    it('rejects invalid, fractional, and out-of-Date-range references', () => {
        expect(() => parseUnixTimestampSeconds(1.5)).toThrow(DurationEvaluationError);
        expect(() => parseUnixTimestampSeconds(Number.MAX_SAFE_INTEGER)).toThrow(DurationEvaluationError);
        expect(() => addDuration(unixSeconds('2024-01-01T00:00:00Z'), parseDuration('P4294967295Y'))).toThrow(
            DurationEvaluationError
        );
        expect(() => addDuration(unixSeconds('2024-01-01T00:00:00Z'), parseDuration('P4294967295D'))).toThrow(
            DurationEvaluationError
        );
    });

    it('accepts the exact Date endpoints but rejects a deadline beyond either endpoint', () => {
        const minimum = parseUnixTimestampSeconds(-8_640_000_000_000);
        const maximum = parseUnixTimestampSeconds(8_640_000_000_000);

        expect(() => addDuration(maximum, parseDuration('PT1S'))).toThrow(DurationEvaluationError);
        expect(() => addDuration(minimum, parseDuration('P1D'))).not.toThrow();
    });

    it('validates calendar-dependent caps against the same supplied reference', () => {
        const withinYear = unixSeconds('2023-03-01T00:00:00Z');
        const outsideYear = unixSeconds('2024-03-01T00:00:00Z');

        expect(() => validateDurationSetting('AUDIT_RETENTION', 'P366D', withinYear)).not.toThrow();
        expect(() => validateDurationSetting('AUDIT_RETENTION', 'P366D', outsideYear)).toThrowError(
            expect.objectContaining({ setting: 'AUDIT_RETENTION', reason: 'above-maximum' })
        );
    });
});
