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

import {
    addDuration,
    createDuration,
    DurationEvaluationError,
    parseUnixTimestampSeconds,
    type Duration,
    type DurationComponents,
    type UnixTimestampSeconds,
} from './Duration';

const makeDuration = (components: Partial<DurationComponents>): Duration =>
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

/** Closed duration policy keys; operator settings are startup inputs, not customer lookups. */
export const DURATION_POLICIES = Object.freeze({
    JWT_LIFETIME: Object.freeze({
        defaultValue: 'PT1H',
        minimum: makeDuration({ seconds: 1 }),
        maximum: makeDuration({ hours: 1 }),
    }),
    REFRESH_LIFETIME: Object.freeze({
        defaultValue: 'PT1H',
        minimum: makeDuration({ seconds: 1 }),
        maximum: makeDuration({ days: 7 }),
    }),
    SESSION_IDLE_TIMEOUT: Object.freeze({
        defaultValue: 'PT1H',
        minimum: makeDuration({ seconds: 1 }),
        maximum: makeDuration({ hours: 24 }),
    }),
    SESSION_ABSOLUTE_TIMEOUT: Object.freeze({
        defaultValue: 'PT1H',
        minimum: makeDuration({ seconds: 1 }),
        maximum: makeDuration({ days: 7 }),
    }),
    AUDIT_RETENTION: Object.freeze({
        defaultValue: 'P30D',
        minimum: makeDuration({ days: 1 }),
        maximum: makeDuration({ years: 1 }),
    }),
    /** How long an ended session (revoked or expired) is kept before the local cleanup removes it. */
    SESSION_CLEANUP_RETENTION: Object.freeze({
        defaultValue: 'P7D',
        minimum: makeDuration({ days: 1 }),
        maximum: makeDuration({ days: 30 }),
    }),
    SELECTION_TICKET_LIFETIME: Object.freeze({
        defaultValue: 'PT5M',
        minimum: makeDuration({ seconds: 1 }),
        maximum: makeDuration({ minutes: 5 }),
    }),
});

/** A setting whose value is validated independently before deadline clipping. */
export type DurationSetting = keyof typeof DURATION_POLICIES;

/** Session values are elapsed-time only and share a ceiling beyond their stricter key caps. */
const SESSION_DURATION_SETTINGS: ReadonlySet<DurationSetting> = new Set([
    'JWT_LIFETIME',
    'REFRESH_LIFETIME',
    'SESSION_IDLE_TIMEOUT',
    'SESSION_ABSOLUTE_TIMEOUT',
]);
const MAX_SESSION_DURATION = makeDuration({ hours: 720 });

/** Typed reasons for rejecting a configured duration. */
export type DurationSettingErrorReason =
    | 'invalid-value'
    | 'invalid-reference'
    | 'arithmetic-overflow'
    | 'below-minimum'
    | 'above-maximum'
    | 'inverted-bounds';

/** Safe, setting-specific duration configuration error that excludes raw values. */
export class DurationSettingValidationError extends Error {
    readonly setting: DurationSetting;
    readonly reason: DurationSettingErrorReason;

    constructor(setting: DurationSetting, reason: DurationSettingErrorReason) {
        super(`Duration setting ${setting} is invalid (${reason}).`);
        this.name = 'DurationSettingValidationError';
        this.setting = setting;
        this.reason = reason;
    }
}

/** One parsed duration and its checked forward deadline at a particular reference. */
export type BoundedDuration = {
    readonly setting: DurationSetting;
    readonly duration: Duration;
    readonly deadline: UnixTimestampSeconds;
};

/** Validates value/minimum/maximum against deadlines from exactly the same reference. */
export const validateDurationSetting = (
    setting: DurationSetting,
    duration: Duration,
    reference: UnixTimestampSeconds
): BoundedDuration => {
    const policy = DURATION_POLICIES[setting];
    const isSessionDuration = SESSION_DURATION_SETTINGS.has(setting);

    try {
        parseUnixTimestampSeconds(reference);
    } catch {
        throw new DurationSettingValidationError(setting, 'invalid-reference');
    }

    // The cleanup retention is subtracted from "now" as a plain elapsed span, so it is elapsed-time only as well.
    if (
        (isSessionDuration || setting === 'SESSION_CLEANUP_RETENTION') &&
        (duration.years > 0 || duration.months > 0)
    ) {
        throw new DurationSettingValidationError(setting, 'invalid-value');
    }

    let valueDeadline: UnixTimestampSeconds;
    let minimumDeadline: UnixTimestampSeconds;
    let maximumDeadline: UnixTimestampSeconds;
    let maximumSessionDeadline: UnixTimestampSeconds | undefined;

    try {
        valueDeadline = addDuration(reference, duration);
        minimumDeadline = addDuration(reference, policy.minimum);
        maximumDeadline = addDuration(reference, policy.maximum);
        maximumSessionDeadline = isSessionDuration ? addDuration(reference, MAX_SESSION_DURATION) : undefined;
    } catch (error) {
        throw new DurationSettingValidationError(
            setting,
            error instanceof DurationEvaluationError && error.reason === 'invalid-reference'
                ? 'invalid-reference'
                : 'arithmetic-overflow'
        );
    }

    if (minimumDeadline > maximumDeadline) {
        throw new DurationSettingValidationError(setting, 'inverted-bounds');
    }

    if (valueDeadline < minimumDeadline) {
        throw new DurationSettingValidationError(setting, 'below-minimum');
    }

    if (
        valueDeadline > maximumDeadline ||
        (maximumSessionDeadline !== undefined && valueDeadline > maximumSessionDeadline)
    ) {
        throw new DurationSettingValidationError(setting, 'above-maximum');
    }

    return Object.freeze({ setting, duration, deadline: valueDeadline });
};

/** Validated initial profile for one customer or global operator context. */
export type SessionDurationProfile = {
    readonly jwtLifetime: BoundedDuration;
    readonly refreshLifetime: BoundedDuration;
    readonly idleTimeout: BoundedDuration;
    readonly absoluteTimeout: BoundedDuration;
};

/** Pure initial deadline calculation; it creates no session, token, or persistence effect. */
export const createSessionDeadlinePlan = (
    reference: UnixTimestampSeconds,
    profile: SessionDurationProfile
): SessionDeadlinePlan => {
    assertSetting(profile.jwtLifetime, 'JWT_LIFETIME');
    assertSetting(profile.refreshLifetime, 'REFRESH_LIFETIME');
    assertSetting(profile.idleTimeout, 'SESSION_IDLE_TIMEOUT');
    assertSetting(profile.absoluteTimeout, 'SESSION_ABSOLUTE_TIMEOUT');

    const absoluteExpiresAt = addDuration(reference, profile.absoluteTimeout.duration);
    const idleExpiresAt = minDeadline(addDuration(reference, profile.idleTimeout.duration), absoluteExpiresAt);
    const jwtExpiresAt = minDeadline(
        addDuration(reference, profile.jwtLifetime.duration),
        idleExpiresAt,
        absoluteExpiresAt
    );
    const refreshExpiresAt = minDeadline(
        addDuration(reference, profile.refreshLifetime.duration),
        idleExpiresAt,
        absoluteExpiresAt
    );

    return Object.freeze({ absoluteExpiresAt, idleExpiresAt, jwtExpiresAt, refreshExpiresAt });
};

/** Initial deadlines only; no session lifecycle or persistence behavior is implied. */
export type SessionDeadlinePlan = {
    readonly absoluteExpiresAt: UnixTimestampSeconds;
    readonly idleExpiresAt: UnixTimestampSeconds;
    readonly jwtExpiresAt: UnixTimestampSeconds;
    readonly refreshExpiresAt: UnixTimestampSeconds;
};

const assertSetting = (duration: BoundedDuration, expected: DurationSetting): void => {
    if (duration.setting !== expected) {
        throw new DurationSettingValidationError(expected, 'invalid-value');
    }
};

const minDeadline = (...deadlines: readonly UnixTimestampSeconds[]): UnixTimestampSeconds =>
    deadlines.reduce((minimum, deadline) => (deadline < minimum ? deadline : minimum));
