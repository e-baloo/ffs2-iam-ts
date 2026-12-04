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
import { DurationParseError } from '../../../domain/durations/Duration';
import { Iso8601DurationParserAdapter } from './Iso8601DurationParserAdapter';

const parser = new Iso8601DurationParserAdapter();

describe('ISO 8601 duration parser adapter', () => {
    it('parses the approved integer profile, including combined weeks and zero components', () => {
        expect(parser.parse('P1W2DT3H')).toMatchObject({
            years: 0,
            months: 0,
            weeks: 1,
            days: 2,
            hours: 3,
            minutes: 0,
            seconds: 0,
        });
        expect(parser.parse('P0001Y0M')).toMatchObject({ years: 1, months: 0 });
        expect(parser.parse('PT4294967295S').seconds).toBe(0xffff_ffff);
    });

    it.each([
        '',
        'PT',
        'P',
        'P0D',
        'P1.5D',
        'PT1.0H',
        'PT1.5S',
        'PT0.0S',
        'PT1,5S',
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
        'prefixP1D',
    ])('rejects invalid duration syntax %j without including it in the error', value => {
        expect(() => parser.parse(value)).toThrow(DurationParseError);

        try {
            parser.parse(value);
        } catch (error) {
            expect((error as Error).message).not.toContain(value === '' ? 'P' : value);
        }
    });

    it('rejects numeric components above the unsigned 32-bit bound', () => {
        expect(() => parser.parse('P4294967296D')).toThrowError(
            expect.objectContaining({ reason: 'component-overflow' })
        );
        expect(() => parser.parse('P999999999999999999999999D')).toThrowError(
            expect.objectContaining({ reason: 'component-overflow' })
        );
    });
});
