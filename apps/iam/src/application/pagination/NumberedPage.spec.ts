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
import { buildNumberedPage, normalizeNumberedPageRequest } from './NumberedPage';

describe('numbered pages (ADR-029)', () => {
    it('defaults to page 1 of 25 and accepts the 10-100 bounds', () => {
        expect(normalizeNumberedPageRequest({})).toEqual({ page: 1, page_size: 25 });
        expect(normalizeNumberedPageRequest({ page: 3, page_size: 10 })).toEqual({ page: 3, page_size: 10 });
        expect(normalizeNumberedPageRequest({ page_size: 100 })).toEqual({ page: 1, page_size: 100 });
    });

    it('rejects, never clamps, anything outside the contract', () => {
        for (const request of [
            { page: 0 },
            { page: -1 },
            { page: 1.5 },
            { page_size: 9 },
            { page_size: 101 },
            { page_size: 25.5 },
            { page: Number.MAX_SAFE_INTEGER, page_size: 100 },
            { page: Number.NaN },
        ]) {
            expect(() => normalizeNumberedPageRequest(request)).toThrow(TypeError);
        }
    });

    it('builds the exact envelope, including an empty page', () => {
        expect(buildNumberedPage(['a'], 41, { page: 2, page_size: 25 })).toEqual({
            items: ['a'],
            pagination: { page: 2, page_size: 25, total_items: 41, total_pages: 2 },
        });
        expect(buildNumberedPage([], 0, { page: 1, page_size: 25 }).pagination).toEqual({
            page: 1,
            page_size: 25,
            total_items: 0,
            total_pages: 0,
        });
        expect(() => buildNumberedPage([], -1, { page: 1, page_size: 25 })).toThrow(RangeError);
    });
});
