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
import { createDuration, parseUnixTimestampSeconds, type Duration, type DurationComponents } from './Duration';
import {
    createSessionDeadlinePlan,
    DurationSettingValidationError,
    validateDurationSetting,
} from './DurationPolicy';

const reference = parseUnixTimestampSeconds(Date.parse('2026-03-01T12:00:00Z') / 1_000);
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

describe('duration setting policies', () => {
    it('applies the approved defaults and inclusive minimum/maximum bounds', () => {
        expect(validateDurationSetting('JWT_LIFETIME', duration({ seconds: 1 }), reference).setting).toBe(
            'JWT_LIFETIME'
        );
        expect(validateDurationSetting('JWT_LIFETIME', duration({ hours: 1 }), reference).setting).toBe(
            'JWT_LIFETIME'
        );
        expect(validateDurationSetting('REFRESH_LIFETIME', duration({ days: 7 }), reference).setting).toBe(
            'REFRESH_LIFETIME'
        );
        expect(validateDurationSetting('SESSION_IDLE_TIMEOUT', duration({ hours: 24 }), reference).setting).toBe(
            'SESSION_IDLE_TIMEOUT'
        );
        expect(validateDurationSetting('SESSION_ABSOLUTE_TIMEOUT', duration({ days: 7 }), reference).setting).toBe(
            'SESSION_ABSOLUTE_TIMEOUT'
        );
        expect(validateDurationSetting('AUDIT_RETENTION', duration({ days: 1 }), reference).setting).toBe(
            'AUDIT_RETENTION'
        );
        expect(validateDurationSetting('AUDIT_RETENTION', duration({ years: 1 }), reference).setting).toBe(
            'AUDIT_RETENTION'
        );
        expect(validateDurationSetting('SELECTION_TICKET_LIFETIME', duration({ minutes: 5 }), reference).setting).toBe(
            'SELECTION_TICKET_LIFETIME'
        );
        expect(validateDurationSetting('SESSION_CLEANUP_RETENTION', duration({ days: 1 }), reference).setting).toBe(
            'SESSION_CLEANUP_RETENTION'
        );
        expect(validateDurationSetting('SESSION_CLEANUP_RETENTION', duration({ days: 30 }), reference).setting).toBe(
            'SESSION_CLEANUP_RETENTION'
        );
    });

    it('keeps the session cleanup retention between one and thirty days and elapsed-time only', () => {
        expect(() => validateDurationSetting('SESSION_CLEANUP_RETENTION', duration({ hours: 23 }), reference)).toThrow(
            expect.objectContaining({ reason: 'below-minimum' })
        );
        expect(() => validateDurationSetting('SESSION_CLEANUP_RETENTION', duration({ days: 31 }), reference)).toThrow(
            expect.objectContaining({ reason: 'above-maximum' })
        );

        for (const calendar of [duration({ months: 1 }), duration({ years: 1 })]) {
            expect(() => validateDurationSetting('SESSION_CLEANUP_RETENTION', calendar, reference)).toThrow(
                expect.objectContaining({ reason: 'invalid-value' })
            );
        }
    });

    it.each([
        ['JWT_LIFETIME', duration({ hours: 1, seconds: 1 })],
        ['SESSION_IDLE_TIMEOUT', duration({ hours: 24, seconds: 1 })],
        ['SESSION_ABSOLUTE_TIMEOUT', duration({ days: 8 })],
        ['AUDIT_RETENTION', duration({ hours: 23, minutes: 59, seconds: 59 })],
        ['SELECTION_TICKET_LIFETIME', duration({ minutes: 5, seconds: 1 })],
    ] as const)('rejects out-of-policy value for %s with a typed reason', (setting, value) => {
        try {
            validateDurationSetting(setting, value, reference);
            expect.fail('Expected duration validation to fail.');
        } catch (error) {
            expect(error).toBeInstanceOf(DurationSettingValidationError);
            expect((error as Error).message).toContain(setting);
        }
    });

    it('rejects calendar years and date months for every session setting', () => {
        const sessionSettings = [
            'JWT_LIFETIME',
            'REFRESH_LIFETIME',
            'SESSION_IDLE_TIMEOUT',
            'SESSION_ABSOLUTE_TIMEOUT',
        ] as const;
        const calendarDurations = [duration({ years: 1 }), duration({ months: 1 })];

        for (const setting of sessionSettings) {
            for (const value of calendarDurations) {
                expect(() => validateDurationSetting(setting, value, reference)).toThrow(
                    expect.objectContaining({ setting, reason: 'invalid-value' })
                );
            }
        }
    });

    it('keeps every session setting within the overall 720-hour ceiling and its stricter key maximum', () => {
        const sessionSettings = [
            'JWT_LIFETIME',
            'REFRESH_LIFETIME',
            'SESSION_IDLE_TIMEOUT',
            'SESSION_ABSOLUTE_TIMEOUT',
        ] as const;

        for (const setting of sessionSettings) {
            expect(() => validateDurationSetting(setting, duration({ hours: 720 }), reference)).toThrow(
                expect.objectContaining({ setting, reason: 'above-maximum' })
            );
        }
    });

    it('validates every duration first, then clips credentials and idle validity to absolute expiry', () => {
        const profile = {
            jwtLifetime: validateDurationSetting('JWT_LIFETIME', duration({ hours: 1 }), reference),
            refreshLifetime: validateDurationSetting('REFRESH_LIFETIME', duration({ days: 7 }), reference),
            idleTimeout: validateDurationSetting('SESSION_IDLE_TIMEOUT', duration({ hours: 24 }), reference),
            absoluteTimeout: validateDurationSetting('SESSION_ABSOLUTE_TIMEOUT', duration({ hours: 1 }), reference),
        };
        const plan = createSessionDeadlinePlan(reference, profile);

        expect(plan.absoluteExpiresAt).toBe(reference + 60 * 60);
        expect(plan.idleExpiresAt).toBe(plan.absoluteExpiresAt);
        expect(plan.jwtExpiresAt).toBe(plan.absoluteExpiresAt);
        expect(plan.refreshExpiresAt).toBe(plan.absoluteExpiresAt);
    });
});
