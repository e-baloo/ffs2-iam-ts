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

import { z } from 'zod';

const MAX_COMPONENT_VALUE = 0xffff_ffff;
const MIN_SUPPORTED_UNIX_SECONDS = -8_640_000_000_000;
const MAX_SUPPORTED_UNIX_SECONDS = 8_640_000_000_000;
const SECONDS_PER_DAY = 86_400n;
const MILLISECONDS_PER_SECOND = 1_000;

/** One integer ISO-8601 duration component, with weeks retained separately. */
export interface DurationComponents {
    readonly years: number;
    readonly months: number;
    readonly weeks: number;
    readonly days: number;
    readonly hours: number;
    readonly minutes: number;
    readonly seconds: number;
}

declare const validatedDuration: unique symbol;

/** A duration created by the strict integer grammar parser. */
export type Duration = Readonly<DurationComponents> & {
    readonly [validatedDuration]: true;
};

/** A safe whole Unix second inside JavaScript's representable Date range. */
export const UnixTimestampSecondsSchema = z
    .number()
    .int()
    .safe()
    .min(MIN_SUPPORTED_UNIX_SECONDS)
    .max(MAX_SUPPORTED_UNIX_SECONDS)
    .brand<'UnixTimestampSeconds'>();

/** Immutable domain representation of a whole UTC Unix second. */
export type UnixTimestampSeconds = z.infer<typeof UnixTimestampSecondsSchema>;

/** Typed reasons for rejecting duration syntax or component values. */
export type DurationParseErrorReason = 'syntax' | 'component-overflow' | 'zero-duration';

/** Safe parser error that never includes the rejected duration string. */
export class DurationParseError extends Error {
    readonly reason: DurationParseErrorReason;

    constructor(reason: DurationParseErrorReason) {
        super(`Duration is invalid (${reason}).`);
        this.name = 'DurationParseError';
        this.reason = reason;
    }
}

/** Typed reasons for rejecting a reference or duration deadline calculation. */
export type DurationEvaluationErrorReason = 'invalid-reference' | 'arithmetic-overflow';

/** Safe evaluation error without reference values or unchecked intermediate data. */
export class DurationEvaluationError extends Error {
    readonly reason: DurationEvaluationErrorReason;

    constructor(reason: DurationEvaluationErrorReason) {
        super(`Duration evaluation failed (${reason}).`);
        this.name = 'DurationEvaluationError';
        this.reason = reason;
    }
}

/** Parses the approved ordered integer ISO-8601 subset in one pass. */
export const parseDuration = (raw: string): Duration => {
    if (raw.length < 2 || raw.charCodeAt(0) !== 0x50) {
        throw new DurationParseError('syntax');
    }

    const components: {
        years: number;
        months: number;
        weeks: number;
        days: number;
        hours: number;
        minutes: number;
        seconds: number;
    } = { years: 0, months: 0, weeks: 0, days: 0, hours: 0, minutes: 0, seconds: 0 };

    let index = 1;
    let inTime = false;
    let sawTimeMarker = false;
    let sawAnyComponent = false;
    let sawTimeComponent = false;
    let previousDateRank = 0;
    let previousTimeRank = 0;

    while (index < raw.length) {
        if (raw.charCodeAt(index) === 0x54) {
            if (sawTimeMarker) {
                throw new DurationParseError('syntax');
            }

            sawTimeMarker = true;
            inTime = true;
            index += 1;
            continue;
        }

        const numberStart = index;
        let value = 0;

        while (index < raw.length) {
            const digit = raw.charCodeAt(index) - 0x30;

            if (digit < 0 || digit > 9) {
                break;
            }

            value = value * 10 + digit;

            if (value > MAX_COMPONENT_VALUE) {
                throw new DurationParseError('component-overflow');
            }

            index += 1;
        }

        if (index === numberStart || index >= raw.length) {
            throw new DurationParseError('syntax');
        }

        const unit = raw[index];
        index += 1;
        sawAnyComponent = true;

        if (inTime) {
            const rank = unit === 'H' ? 1 : unit === 'M' ? 2 : unit === 'S' ? 3 : 0;

            if (rank === 0 || rank <= previousTimeRank) {
                throw new DurationParseError('syntax');
            }

            previousTimeRank = rank;
            sawTimeComponent = true;

            if (unit === 'H') components.hours = value;
            else if (unit === 'M') components.minutes = value;
            else components.seconds = value;

            continue;
        }

        const rank = unit === 'Y' ? 1 : unit === 'M' ? 2 : unit === 'W' ? 3 : unit === 'D' ? 4 : 0;

        if (rank === 0 || rank <= previousDateRank) {
            throw new DurationParseError('syntax');
        }

        previousDateRank = rank;

        if (unit === 'Y') components.years = value;
        else if (unit === 'M') components.months = value;
        else if (unit === 'W') components.weeks = value;
        else components.days = value;
    }

    if (!sawAnyComponent || (sawTimeMarker && !sawTimeComponent)) {
        throw new DurationParseError('syntax');
    }

    if (Object.values(components).every(component => component === 0)) {
        throw new DurationParseError('zero-duration');
    }

    return Object.freeze(components) as Duration;
};

/** Validates and returns a whole Unix second; no mutable Date escapes. */
export const parseUnixTimestampSeconds = (value: number): UnixTimestampSeconds => {
    const parsed = UnixTimestampSecondsSchema.safeParse(value);

    if (!parsed.success) {
        throw new DurationEvaluationError('invalid-reference');
    }

    return parsed.data;
};

/** Calculates a forward deadline using sequential UTC calendar then fixed-time stages. */
export const addDuration = (
    reference: UnixTimestampSeconds,
    duration: Duration
): UnixTimestampSeconds => {
    const validReference = parseUnixTimestampSeconds(reference);
    const date = new Date(validReference * MILLISECONDS_PER_SECOND);

    if (!Number.isFinite(date.getTime())) {
        throw new DurationEvaluationError('invalid-reference');
    }

    if (duration.years > 0) {
        const year = date.getUTCFullYear() + duration.years;
        const month = date.getUTCMonth();
        const day = Math.min(date.getUTCDate(), daysInMonth(year, month));

        if (!Number.isFinite(date.setUTCFullYear(year, month, day))) {
            throw new DurationEvaluationError('arithmetic-overflow');
        }
    }

    if (duration.months > 0) {
        const currentYear = date.getUTCFullYear();
        const monthIndex = date.getUTCMonth() + duration.months;
        const year = currentYear + Math.floor(monthIndex / 12);
        const month = monthIndex - Math.floor(monthIndex / 12) * 12;
        const day = Math.min(date.getUTCDate(), daysInMonth(year, month));

        if (!Number.isFinite(date.setUTCFullYear(year, month, day))) {
            throw new DurationEvaluationError('arithmetic-overflow');
        }
    }

    const calendarSeconds = BigInt(date.getTime()) / BigInt(MILLISECONDS_PER_SECOND);
    const fixedSeconds =
        BigInt(duration.weeks) * 7n * SECONDS_PER_DAY +
        BigInt(duration.days) * SECONDS_PER_DAY +
        BigInt(duration.hours) * 3_600n +
        BigInt(duration.minutes) * 60n +
        BigInt(duration.seconds);
    const result = calendarSeconds + fixedSeconds;

    if (
        result < BigInt(MIN_SUPPORTED_UNIX_SECONDS) ||
        result > BigInt(MAX_SUPPORTED_UNIX_SECONDS)
    ) {
        throw new DurationEvaluationError('arithmetic-overflow');
    }

    return parseUnixTimestampSeconds(Number(result));
};

const daysInMonth = (year: number, month: number): number => {
    if (month === 1) {
        const leapYear = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
        return leapYear ? 29 : 28;
    }

    return month === 3 || month === 5 || month === 8 || month === 10 ? 30 : 31;
};
