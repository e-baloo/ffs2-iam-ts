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
import { SlugSchema } from './Slug';

describe('catalogue slug contract', () => {
    it('accepts canonical lowercase kebab-case values', () => {
        expect(SlugSchema.safeParse('identity-access').success).toBe(true);
        expect(SlugSchema.safeParse('bc1-catalogue').success).toBe(true);
    });

    it.each(['', '1leading-digit', 'Uppercase', 'under_score', '-leading', 'trailing-', 'double--hyphen', 'line\n']) (
        'rejects non-canonical slug %j',
        value => {
            expect(SlugSchema.safeParse(value).success).toBe(false);
        }
    );
});
