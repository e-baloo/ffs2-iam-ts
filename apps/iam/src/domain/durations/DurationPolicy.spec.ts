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
import { parseUnixTimestampSeconds } from './Duration';
import {
    createSessionDeadlinePlan,
    DurationSettingValidationError,
    validateDurationSetting,
} from './DurationPolicy';

const reference = parseUnixTimestampSeconds(Date.parse('2026-03-01T12:00:00Z') / 1_000);

describe('duration setting policies', () => {
    it('applies the approved defaults and inclusive minimum/maximum bounds', () => {
        expect(validateDurationSetting('JWT_LIFETIME', 'PT1S', reference).setting).toBe('JWT_LIFETIME');
        expect(validateDurationSetting('JWT_LIFETIME', 'PT1H', reference).setting).toBe('JWT_LIFETIME');
        expect(validateDurationSetting('REFRESH_LIFETIME', 'P7D', reference).setting).toBe('REFRESH_LIFETIME');
        expect(validateDurationSetting('SESSION_IDLE_TIMEOUT', 'PT24H', reference).setting).toBe(
            'SESSION_IDLE_TIMEOUT'
        );
        expect(validateDurationSetting('SESSION_ABSOLUTE_TIMEOUT', 'P7D', reference).setting).toBe(
            'SESSION_ABSOLUTE_TIMEOUT'
        );
        expect(validateDurationSetting('AUDIT_RETENTION', 'P1D', reference).setting).toBe('AUDIT_RETENTION');
        expect(validateDurationSetting('AUDIT_RETENTION', 'P1Y', reference).setting).toBe('AUDIT_RETENTION');
        expect(validateDurationSetting('SELECTION_TICKET_LIFETIME', 'PT5M', reference).setting).toBe(
            'SELECTION_TICKET_LIFETIME'
        );
    });

    it.each([
        ['JWT_LIFETIME', 'PT1H1S'],
        ['REFRESH_LIFETIME', 'PT0S'],
        ['SESSION_IDLE_TIMEOUT', 'PT24H1S'],
        ['SESSION_ABSOLUTE_TIMEOUT', 'P8D'],
        ['AUDIT_RETENTION', 'PT23H59M59S'],
        ['SELECTION_TICKET_LIFETIME', 'PT5M1S'],
    ] as const)('rejects %s value %s with a typed reason and no raw setting value', (setting, rawValue) => {
        try {
            validateDurationSetting(setting, rawValue, reference);
            expect.fail('Expected duration validation to fail.');
        } catch (error) {
            expect(error).toBeInstanceOf(DurationSettingValidationError);
            expect((error as Error).message).toContain(setting);
            expect((error as Error).message).not.toContain(rawValue);
        }
    });

    it('validates every duration first, then clips credentials and idle validity to absolute expiry', () => {
        const profile = {
            jwtLifetime: validateDurationSetting('JWT_LIFETIME', 'PT1H', reference),
            refreshLifetime: validateDurationSetting('REFRESH_LIFETIME', 'P7D', reference),
            idleTimeout: validateDurationSetting('SESSION_IDLE_TIMEOUT', 'PT24H', reference),
            absoluteTimeout: validateDurationSetting('SESSION_ABSOLUTE_TIMEOUT', 'PT1H', reference),
        };
        const plan = createSessionDeadlinePlan(reference, profile);

        expect(plan.absoluteExpiresAt).toBe(reference + 60 * 60);
        expect(plan.idleExpiresAt).toBe(plan.absoluteExpiresAt);
        expect(plan.jwtExpiresAt).toBe(plan.absoluteExpiresAt);
        expect(plan.refreshExpiresAt).toBe(plan.absoluteExpiresAt);
    });
});
