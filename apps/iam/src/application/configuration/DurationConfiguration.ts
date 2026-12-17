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

import type { CustomerConfigPort } from '../ports/CustomerConfigPort';
import type { DurationParserPort } from '../ports/DurationParserPort';
import type { CustomerId } from '../../domain/identifiers';
import {
    DURATION_POLICIES,
    DurationSettingValidationError,
    validateDurationSetting,
    type BoundedDuration,
    type SessionDurationProfile,
    type UnixTimestampSeconds,
} from '../../domain/durations';

/** Resolves and validates the four independent customer values before a write transaction. */
export const resolveCustomerSessionDurationProfile = async (
    config: CustomerConfigPort,
    durationParser: DurationParserPort,
    customerId: CustomerId,
    reference: UnixTimestampSeconds
): Promise<SessionDurationProfile> => {
    const scope = { kind: 'customer' as const, customerId };
    const [jwtLifetime, refreshLifetime, idleTimeout, absoluteTimeout] = await Promise.all([
        config.getConfig(scope, 'bc-iam', 'JWT_LIFETIME', DURATION_POLICIES.JWT_LIFETIME.defaultValue),
        config.getConfig(scope, 'bc-iam', 'REFRESH_LIFETIME', DURATION_POLICIES.REFRESH_LIFETIME.defaultValue),
        config.getConfig(
            scope,
            'bc-iam',
            'SESSION_IDLE_TIMEOUT',
            DURATION_POLICIES.SESSION_IDLE_TIMEOUT.defaultValue
        ),
        config.getConfig(
            scope,
            'bc-iam',
            'SESSION_ABSOLUTE_TIMEOUT',
            DURATION_POLICIES.SESSION_ABSOLUTE_TIMEOUT.defaultValue
        ),
    ]);

    return Object.freeze({
        jwtLifetime: validateRawDurationSetting(durationParser, 'JWT_LIFETIME', jwtLifetime, reference),
        refreshLifetime: validateRawDurationSetting(durationParser, 'REFRESH_LIFETIME', refreshLifetime, reference),
        idleTimeout: validateRawDurationSetting(durationParser, 'SESSION_IDLE_TIMEOUT', idleTimeout, reference),
        absoluteTimeout: validateRawDurationSetting(
            durationParser,
            'SESSION_ABSOLUTE_TIMEOUT',
            absoluteTimeout,
            reference
        ),
    });
};

/** Validates global operator startup settings without a fake customer/config lookup. */
export const resolveGlobalOperatorDurationProfile = (
    durationParser: DurationParserPort,
    reference: UnixTimestampSeconds,
    values: Readonly<{
        jwtLifetime?: string;
        refreshLifetime?: string;
        idleTimeout?: string;
        absoluteTimeout?: string;
    }> = {}
): SessionDurationProfile =>
    Object.freeze({
        jwtLifetime: validateRawDurationSetting(
            durationParser,
            'JWT_LIFETIME',
            values.jwtLifetime ?? DURATION_POLICIES.JWT_LIFETIME.defaultValue,
            reference
        ),
        refreshLifetime: validateRawDurationSetting(
            durationParser,
            'REFRESH_LIFETIME',
            values.refreshLifetime ?? DURATION_POLICIES.REFRESH_LIFETIME.defaultValue,
            reference
        ),
        idleTimeout: validateRawDurationSetting(
            durationParser,
            'SESSION_IDLE_TIMEOUT',
            values.idleTimeout ?? DURATION_POLICIES.SESSION_IDLE_TIMEOUT.defaultValue,
            reference
        ),
        absoluteTimeout: validateRawDurationSetting(
            durationParser,
            'SESSION_ABSOLUTE_TIMEOUT',
            values.absoluteTimeout ?? DURATION_POLICIES.SESSION_ABSOLUTE_TIMEOUT.defaultValue,
            reference
        ),
    });

/** Resolves the one global audit policy lookup, independent of event customer scope. */
export const resolveAuditRetention = async (
    config: CustomerConfigPort,
    durationParser: DurationParserPort,
    reference: UnixTimestampSeconds
): Promise<BoundedDuration> => {
    const rawValue = await config.getConfig(
        { kind: 'common' },
        'bc-audit',
        'AUDIT_RETENTION',
        DURATION_POLICIES.AUDIT_RETENTION.defaultValue
    );

    return validateRawDurationSetting(durationParser, 'AUDIT_RETENTION', rawValue, reference);
};

/**
 * Validates the global ended-session retention startup value and returns it as a plain elapsed span in
 * milliseconds (the setting is elapsed-time only, so a deadline from `reference` is exactly that span ahead).
 */
export const resolveSessionCleanupRetentionMs = (
    durationParser: DurationParserPort,
    reference: UnixTimestampSeconds,
    rawValue: string = DURATION_POLICIES.SESSION_CLEANUP_RETENTION.defaultValue
): number =>
    (validateRawDurationSetting(durationParser, 'SESSION_CLEANUP_RETENTION', rawValue, reference).deadline - reference) *
    1_000;

/** Validates the global selection-ticket startup value without customer lookup. */
export const resolveSelectionTicketLifetime = (
    durationParser: DurationParserPort,
    reference: UnixTimestampSeconds,
    rawValue: string = DURATION_POLICIES.SELECTION_TICKET_LIFETIME.defaultValue
): BoundedDuration =>
    validateRawDurationSetting(durationParser, 'SELECTION_TICKET_LIFETIME', rawValue, reference);

const validateRawDurationSetting = (
    durationParser: DurationParserPort,
    setting: keyof typeof DURATION_POLICIES,
    rawValue: string,
    reference: UnixTimestampSeconds
): BoundedDuration => {
    try {
        return validateDurationSetting(setting, durationParser.parse(rawValue), reference);
    } catch (error) {
        if (error instanceof DurationSettingValidationError) {
            throw error;
        }

        throw new DurationSettingValidationError(setting, 'invalid-value');
    }
};
