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
import type {
    AuditConfigKey,
    CommonConfigScope,
    ConfigNamespace,
    ConfigScope,
    CustomerConfigPort,
    CustomerConfigScope,
    IamConfigKey,
} from '../ports/CustomerConfigPort';
import { ConfigLookupSchema, ConfigScopeSchema } from '../ports/CustomerConfigPort';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { Iso8601DurationParserAdapter } from '../../adapters/outbound/durations/Iso8601DurationParserAdapter';
import {
    resolveAuditRetention,
    resolveCustomerSessionDurationProfile,
    resolveGlobalOperatorDurationProfile,
    resolveSelectionTicketLifetime,
} from './DurationConfiguration';
import { DefaultConfigAdapter } from '../../adapters/outbound/config/DefaultConfigAdapter';

const reference = parseUnixTimestampSeconds(Date.parse('2026-03-01T12:00:00Z') / 1_000);
const durationParser = new Iso8601DurationParserAdapter();

describe('configuration scope and lookup contracts', () => {
    it('keeps the common marker out of CustomerId and rejects padded or widened scope values', () => {
        expect(ConfigScopeSchema.safeParse({ kind: 'customer', customerId: '1000000001' }).success).toBe(true);
        expect(ConfigScopeSchema.safeParse({ kind: 'customer', customerId: '*' }).success).toBe(false);
        expect(ConfigScopeSchema.safeParse({ kind: 'customer', customerId: ' * ' }).success).toBe(false);
        expect(ConfigScopeSchema.safeParse({ kind: 'common', customerId: '*' }).success).toBe(false);
    });

    it('allows only exact namespace/key/scope combinations', () => {
        const customerId = parseCustomerId('1000000001');

        expect(
            ConfigLookupSchema.safeParse({
                scope: { kind: 'customer', customerId },
                namespace: 'bc-iam',
                key: 'JWT_LIFETIME',
            }).success
        ).toBe(true);
        expect(
            ConfigLookupSchema.safeParse({
                scope: { kind: 'customer', customerId },
                namespace: 'bc-audit',
                key: 'AUDIT_RETENTION',
            }).success
        ).toBe(false);
        expect(
            ConfigLookupSchema.safeParse({
                scope: { kind: 'common' },
                namespace: 'bc-audit',
                key: 'AUDIT_RETENTION',
            }).success
        ).toBe(true);
        expect(
            ConfigLookupSchema.safeParse({
                scope: { kind: 'common' },
                namespace: 'bc-iam',
                key: 'JWT_LIFETIME',
            }).success
        ).toBe(false);
        expect(
            ConfigLookupSchema.safeParse({
                scope: { kind: 'common' },
                namespace: 'bc-audit',
                key: ' RETENTION ',
            }).success
        ).toBe(false);
    });
});

describe('defaults-only and configuration resolvers', () => {
    it('returns supplied defaults unchanged for both concrete and common scopes', async () => {
        const adapter = new DefaultConfigAdapter();
        const customerScope = { kind: 'customer' as const, customerId: parseCustomerId('1000000001') };
        const commonScope = { kind: 'common' as const };

        await expect(adapter.getConfig(customerScope, 'bc-iam', 'JWT_LIFETIME', '')).resolves.toBe('');
        await expect(adapter.getConfig(customerScope, 'bc-iam', 'REFRESH_LIFETIME', 'not a duration')).resolves.toBe(
            'not a duration'
        );
        await expect(adapter.getConfig(commonScope, 'bc-audit', 'AUDIT_RETENTION', 'P30D')).resolves.toBe('P30D');
        await expect(adapter.getConfig(commonScope, 'bc-audit', 'AUDIT_RETENTION', 'invalid')).resolves.toBe(
            'invalid'
        );
    });

    it('makes four independent customer lookups with supplied defaults and validates them', async () => {
        const config = new RecordingConfigPort({
            JWT_LIFETIME: 'PT30M',
            REFRESH_LIFETIME: 'P2D',
            SESSION_IDLE_TIMEOUT: 'PT2H',
            SESSION_ABSOLUTE_TIMEOUT: 'P3D',
        });
        const customerId = parseCustomerId('1000000001');
        const profile = await resolveCustomerSessionDurationProfile(config, durationParser, customerId, reference);

        expect(profile.jwtLifetime.setting).toBe('JWT_LIFETIME');
        expect(config.calls.map(call => call.key)).toEqual([
            'JWT_LIFETIME',
            'REFRESH_LIFETIME',
            'SESSION_IDLE_TIMEOUT',
            'SESSION_ABSOLUTE_TIMEOUT',
        ]);
        expect(config.calls.every(call => call.scope.kind === 'customer' && call.scope.customerId === customerId)).toBe(
            true
        );
        expect(config.calls.map(call => call.defaultValue)).toEqual(['PT1H', 'PT1H', 'PT1H', 'PT1H']);
    });

    it('makes exactly one common audit lookup and validates the global retention value', async () => {
        const config = new RecordingConfigPort({ AUDIT_RETENTION: 'P90D' });
        const retention = await resolveAuditRetention(config, durationParser, reference);

        expect(retention.setting).toBe('AUDIT_RETENTION');
        expect(config.calls).toEqual([
            {
                scope: { kind: 'common' },
                namespace: 'bc-audit',
                key: 'AUDIT_RETENTION',
                defaultValue: 'P30D',
            },
        ]);
    });

    it('validates global operator and ticket inputs without customer lookups', () => {
        const profile = resolveGlobalOperatorDurationProfile(
            durationParser,
            reference,
            {
                jwtLifetime: 'PT1H',
                refreshLifetime: 'P7D',
                idleTimeout: 'PT24H',
                absoluteTimeout: 'P7D',
            }
        );

        expect(profile.absoluteTimeout.setting).toBe('SESSION_ABSOLUTE_TIMEOUT');
        expect(resolveGlobalOperatorDurationProfile(durationParser, reference).jwtLifetime.duration.hours).toBe(1);
        expect(resolveSelectionTicketLifetime(durationParser, reference).setting).toBe('SELECTION_TICKET_LIFETIME');
        expect(() => resolveSelectionTicketLifetime(durationParser, reference, 'PT5M1S')).toThrow(
            expect.objectContaining({ setting: 'SELECTION_TICKET_LIFETIME', reason: 'above-maximum' })
        );
        expect(() => resolveSelectionTicketLifetime(durationParser, reference, 'PT1.5S')).toThrowError(
            expect.objectContaining({ setting: 'SELECTION_TICKET_LIFETIME', reason: 'invalid-value' })
        );
    });

    it('rejects calendar session values for customers and operators while preserving calendar audit retention', async () => {
        const customerId = parseCustomerId('1000000001');

        for (const value of ['P1Y', 'P1M']) {
            const config = new RecordingConfigPort({ SESSION_ABSOLUTE_TIMEOUT: value });
            await expect(
                resolveCustomerSessionDurationProfile(config, durationParser, customerId, reference)
            ).rejects.toMatchObject({ setting: 'SESSION_ABSOLUTE_TIMEOUT', reason: 'invalid-value' });

            expect(() =>
                resolveGlobalOperatorDurationProfile(durationParser, reference, { idleTimeout: value })
            ).toThrow(expect.objectContaining({ setting: 'SESSION_IDLE_TIMEOUT', reason: 'invalid-value' }));
        }

        const auditConfig = new RecordingConfigPort({ AUDIT_RETENTION: 'P1Y' });
        await expect(resolveAuditRetention(auditConfig, durationParser, reference)).resolves.toMatchObject({
            setting: 'AUDIT_RETENTION',
        });
    });
});

type RecordedCall = Readonly<{
    scope: ConfigScope;
    namespace: ConfigNamespace;
    key: IamConfigKey | AuditConfigKey;
    defaultValue: string;
}>;

class RecordingConfigPort implements CustomerConfigPort {
    readonly calls: RecordedCall[] = [];

    constructor(private readonly values: Partial<Record<IamConfigKey | AuditConfigKey, string>>) {}

    getConfig(
        scope: CustomerConfigScope,
        namespace: 'bc-iam',
        key: IamConfigKey,
        defaultValue: string
    ): Promise<string>;
    getConfig(
        scope: CommonConfigScope,
        namespace: 'bc-audit',
        key: 'AUDIT_RETENTION',
        defaultValue: string
    ): Promise<string>;
    async getConfig(
        scope: ConfigScope,
        namespace: ConfigNamespace,
        key: IamConfigKey | AuditConfigKey,
        defaultValue: string
    ): Promise<string> {
        this.calls.push({ scope, namespace, key, defaultValue });
        return this.values[key] ?? defaultValue;
    }
}
