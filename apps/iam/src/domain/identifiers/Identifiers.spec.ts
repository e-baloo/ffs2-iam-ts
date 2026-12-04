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
    InvalidCustomerIdError,
    InvalidTenantIdError,
    isSystemCustomerId,
    parseCustomerId,
    parseTenantId,
} from './Identifiers';

describe('CustomerId normalization', () => {
    it('checks the 128-byte raw limit before trimming, then trims the approved ASCII set and lowercases ASCII', () => {
        expect(parseCustomerId(' \t1000000001\r\n')).toBe('1000000001');
        expect(parseCustomerId(' 018F47A2-7B6C-7ABC-8DEF-0123456789AB ')).toBe(
            '018f47a2-7b6c-7abc-8def-0123456789ab'
        );
        expect(() => parseCustomerId(`${' '.repeat(119)}1000000001`)).toThrow(InvalidCustomerIdError);
    });

    it('preserves ten-digit leading zeroes and reserves their system prefix without classifying UUIDs', () => {
        const normalId = parseCustomerId('1000000001');
        const systemId = parseCustomerId('0000000001');
        const uuid = parseCustomerId('018f47a2-7b6c-7abc-8def-0123456789ab');

        expect(normalId).toBe('1000000001');
        expect(systemId).toBe('0000000001');
        expect(isSystemCustomerId(normalId)).toBe(false);
        expect(isSystemCustomerId(systemId)).toBe(true);
        expect(isSystemCustomerId(uuid)).toBe(false);
    });

    it.each(['١000000001', '100000000', '10000000010', '\u00a01000000001', '1000000001\u00a0'])(
        'rejects a non-canonical customer value %j without exposing it in the error',
        value => {
            try {
                parseCustomerId(value);
                expect.fail('Expected CustomerId validation to fail.');
            } catch (error) {
                expect(error).toBeInstanceOf(InvalidCustomerIdError);
                expect((error as Error).message).not.toContain(value);
            }
        }
    );
});

describe('TenantId normalization', () => {
    it('trims only the approved ASCII edge whitespace and lowercases ASCII', () => {
        expect(parseTenantId(' \tParis-1\r\n')).toBe('paris-1');
    });

    it('accepts the approved grammar and length boundaries', () => {
        expect(parseTenantId('1')).toBe('1');
        expect(parseTenantId('a'.repeat(63))).toBe('a'.repeat(63));
        expect(() => parseTenantId('a'.repeat(64))).toThrow(InvalidTenantIdError);
    });

    it.each(['', '-leading', 'trailing-', 'double--hyphen', 'under_score', 'has space', 'parís', '\u2003paris']) (
        'rejects invalid tenant slug %j',
        value => {
            expect(() => parseTenantId(value)).toThrow(InvalidTenantIdError);
        }
    );
});
