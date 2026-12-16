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

const MAX_DURATION_COMPONENT_VALUE = 0xffff_ffff;
const MIN_SUPPORTED_UNIX_SECONDS = -8_640_000_000_000;
const MAX_SUPPORTED_UNIX_SECONDS = 8_640_000_000_000;
const SECONDS_PER_DAY = 86_400n;
const MILLISECONDS_PER_SECOND = 1_000;

/** One integer ISO-8601 duration component, with weeks retained separately. */
export const DurationComponentsSchema = z
    .strictObject({
        years: z.number(),
        months: z.number(),
        weeks: z.number(),
        days: z.number(),
        hours: z.number(),
        minutes: z.number(),
        seconds: z.number(),
    })
    .readonly();

export type DurationComponents = z.infer<typeof DurationComponentsSchema>;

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

/** Creates the validated domain value from whole, non-negative component values. */
export const createDuration = (components: DurationComponents): Duration => {
    const values = [
        components.years,
        components.months,
        components.weeks,
        components.days,
        components.hours,
        components.minutes,
        components.seconds,
    ];

    if (values.some(value => value < 0)) {
        throw new DurationParseError('syntax');
    }

    if (values.some(value => value > MAX_DURATION_COMPONENT_VALUE)) {
        throw new DurationParseError('component-overflow');
    }

    if (values.some(value => !Number.isSafeInteger(value))) {
        throw new DurationParseError('syntax');
    }

    if (values.every(value => value === 0)) {
        throw new DurationParseError('zero-duration');
    }

    return Object.freeze({
        years: components.years,
        months: components.months,
        weeks: components.weeks,
        days: components.days,
        hours: components.hours,
        minutes: components.minutes,
        seconds: components.seconds,
    }) as Duration;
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

/** Compares elapsed age using the same sequential UTC calendar arithmetic, preserving source milliseconds. */
export const isDurationElapsed = (
    occurredAtMs: number,
    duration: Duration,
    referenceAtMs: number
): boolean => {
    if (
        !Number.isSafeInteger(occurredAtMs) ||
        occurredAtMs < 0 ||
        !Number.isSafeInteger(referenceAtMs) ||
        referenceAtMs < 0
    ) {
        throw new DurationEvaluationError('invalid-reference');
    }

    if (occurredAtMs > referenceAtMs) {
        return false;
    }

    const occurredAtSeconds = parseUnixTimestampSeconds(Math.floor(occurredAtMs / MILLISECONDS_PER_SECOND));
    const deadlineSeconds = addDuration(occurredAtSeconds, duration);
    const deadlineAtMs = deadlineSeconds * MILLISECONDS_PER_SECOND + (occurredAtMs % MILLISECONDS_PER_SECOND);

    return deadlineAtMs <= referenceAtMs;
};

const daysInMonth = (year: number, month: number): number => {
    if (month === 1) {
        const leapYear = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
        return leapYear ? 29 : 28;
    }

    return month === 3 || month === 5 || month === 8 || month === 10 ? 30 : 31;
};
