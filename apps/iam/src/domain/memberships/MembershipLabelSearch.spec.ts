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
    MAX_MEMBERSHIP_SEARCH_LENGTH,
    foldMembershipSearchText,
    parseMembershipSearchQuery,
} from './MembershipLabelSearch';

describe('foldMembershipSearchText', () => {
    it('ignores case and accents, in composed and decomposed spellings alike, and nothing else', () => {
        expect(foldMembershipSearchText('Zoë Östergård')).toBe('zoe ostergard');
        expect(foldMembershipSearchText('Zoe\u0308')).toBe('zoe');
        expect(foldMembershipSearchText('ÉLÉONORE')).toBe('eleonore');
        expect(foldMembershipSearchText('山田 太郎')).toBe('山田 太郎');
        expect(foldMembershipSearchText('a_b%c')).toBe('a_b%c');
    });
});

describe('parseMembershipSearchQuery', () => {
    it('returns the folded term for 2–100 code points of plain text, keeping wildcards literal', () => {
        expect(parseMembershipSearchQuery('Mar')).toBe('mar');
        expect(parseMembershipSearchQuery('Zoë M')).toBe('zoe m');
        expect(parseMembershipSearchQuery('50%')).toBe('50%');
        expect(parseMembershipSearchQuery('a_')).toBe('a_');
        expect(parseMembershipSearchQuery('x'.repeat(MAX_MEMBERSHIP_SEARCH_LENGTH))).toHaveLength(100);
        expect(parseMembershipSearchQuery('\u{1F600}\u{1F600}')).toBe('\u{1F600}\u{1F600}');
    });

    it('rejects, never repairs, short, long, padded, control, invisible and non-string terms', () => {
        for (const value of [
            '',
            'a',
            '\u{1F600}',
            'x'.repeat(MAX_MEMBERSHIP_SEARCH_LENGTH + 1),
            ' ab',
            'ab ',
            'a\tb',
            'a\nb',
            'ab\u0000',
            'a\u200bb',
            'a\u202eb',
            'a\u2028b',
            5,
            undefined,
            null,
            ['ab'],
        ]) {
            expect(() => parseMembershipSearchQuery(value), String(value)).toThrow(TypeError);
        }
    });
});
