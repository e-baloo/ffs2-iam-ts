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
    DurationEvaluationError,
    parseDuration,
    type Duration,
    type UnixTimestampSeconds,
} from './Duration';

/** Closed duration policy keys; operator settings are startup inputs, not customer lookups. */
export const DURATION_POLICIES = Object.freeze({
    JWT_LIFETIME: Object.freeze({ defaultValue: 'PT1H', minimum: 'PT1S', maximum: 'PT1H' }),
    REFRESH_LIFETIME: Object.freeze({ defaultValue: 'PT1H', minimum: 'PT1S', maximum: 'P7D' }),
    SESSION_IDLE_TIMEOUT: Object.freeze({ defaultValue: 'PT1H', minimum: 'PT1S', maximum: 'PT24H' }),
    SESSION_ABSOLUTE_TIMEOUT: Object.freeze({ defaultValue: 'PT1H', minimum: 'PT1S', maximum: 'P7D' }),
    AUDIT_RETENTION: Object.freeze({ defaultValue: 'P30D', minimum: 'P1D', maximum: 'P1Y' }),
    SELECTION_TICKET_LIFETIME: Object.freeze({ defaultValue: 'PT5M', minimum: 'PT1S', maximum: 'PT5M' }),
});

/** A setting whose value is validated independently before deadline clipping. */
export type DurationSetting = keyof typeof DURATION_POLICIES;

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
export interface BoundedDuration {
    readonly setting: DurationSetting;
    readonly duration: Duration;
    readonly deadline: UnixTimestampSeconds;
}

/** Validates value/minimum/maximum against deadlines from exactly the same reference. */
export const validateDurationSetting = (
    setting: DurationSetting,
    rawValue: string,
    reference: UnixTimestampSeconds
): BoundedDuration => {
    const policy = DURATION_POLICIES[setting];
    let value: Duration;
    let minimum: Duration;
    let maximum: Duration;

    try {
        value = parseDuration(rawValue);
        minimum = parseDuration(policy.minimum);
        maximum = parseDuration(policy.maximum);
    } catch {
        throw new DurationSettingValidationError(setting, 'invalid-value');
    }

    let valueDeadline: UnixTimestampSeconds;
    let minimumDeadline: UnixTimestampSeconds;
    let maximumDeadline: UnixTimestampSeconds;

    try {
        valueDeadline = addDuration(reference, value);
        minimumDeadline = addDuration(reference, minimum);
        maximumDeadline = addDuration(reference, maximum);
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

    if (valueDeadline > maximumDeadline) {
        throw new DurationSettingValidationError(setting, 'above-maximum');
    }

    return Object.freeze({ setting, duration: value, deadline: valueDeadline });
};

/** Validated initial profile for one customer or global operator context. */
export interface SessionDurationProfile {
    readonly jwtLifetime: BoundedDuration;
    readonly refreshLifetime: BoundedDuration;
    readonly idleTimeout: BoundedDuration;
    readonly absoluteTimeout: BoundedDuration;
}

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
export interface SessionDeadlinePlan {
    readonly absoluteExpiresAt: UnixTimestampSeconds;
    readonly idleExpiresAt: UnixTimestampSeconds;
    readonly jwtExpiresAt: UnixTimestampSeconds;
    readonly refreshExpiresAt: UnixTimestampSeconds;
}

const assertSetting = (duration: BoundedDuration, expected: DurationSetting): void => {
    if (duration.setting !== expected) {
        throw new DurationSettingValidationError(expected, 'invalid-value');
    }
};

const minDeadline = (...deadlines: readonly UnixTimestampSeconds[]): UnixTimestampSeconds =>
    deadlines.reduce((minimum, deadline) => (deadline < minimum ? deadline : minimum));
