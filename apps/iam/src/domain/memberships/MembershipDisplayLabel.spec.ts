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
import { MAX_MEMBERSHIP_DISPLAY_LABEL_LENGTH, parseMembershipDisplayLabel } from './MembershipDisplayLabel';

describe('parseMembershipDisplayLabel', () => {
    it('accepts ordinary human names, including non-Latin text and single spaces', () => {
        for (const label of ['Alice Martin', 'Zoë Östergård', '山田 太郎', 'O\'Neil-Smith (Paris)', 'A']) {
            expect(parseMembershipDisplayLabel(label)).toBe(label);
        }

        expect(parseMembershipDisplayLabel('x'.repeat(MAX_MEMBERSHIP_DISPLAY_LABEL_LENGTH))).toHaveLength(100);
    });

    it('normalizes to NFC so equal-looking labels are stored identically', () => {
        expect(parseMembershipDisplayLabel('Zoe\u0308')).toBe('Zo\u00eb');
    });

    it('counts code points, not UTF-16 units', () => {
        expect(() => parseMembershipDisplayLabel('\u{1F600}'.repeat(100))).not.toThrow();
        expect(() => parseMembershipDisplayLabel('\u{1F600}'.repeat(101))).toThrow(TypeError);
    });

    it('rejects empty, padded, repeated-space, control, invisible, separator and non-string values', () => {
        for (const value of [
            '',
            ' Alice',
            'Alice ',
            'Alice  Martin',
            'Alice\tMartin',
            'Alice\nMartin',
            'Alice\u0000',
            'Alice\u200bMartin',
            'Alice\u202eMartin',
            'Alice\u00a0Martin',
            'Alice\u2028Martin',
            'x'.repeat(101),
            5,
            undefined,
            null,
        ]) {
            expect(() => parseMembershipDisplayLabel(value), String(value)).toThrow(TypeError);
        }
    });
});
