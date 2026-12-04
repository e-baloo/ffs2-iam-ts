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
import { createDiToken, createDiTokenKey, DiTokenPartsSchema } from './DiToken';

describe('dependency-injection token helpers', () => {
    it('uses the same key for omitted and empty module paths', () => {
        expect(createDiTokenKey({ bc: 'identity-access', binding: 'logger' })).toBe(
            createDiTokenKey({ bc: 'identity-access', modules: [], binding: 'logger' })
        );
    });

    it('supports ordered module paths of arbitrary finite depth', () => {
        expect(
            createDiTokenKey({
                bc: 'identity-access',
                modules: ['sessions', 'refresh'],
                binding: 'repository-reader',
            })
        ).toBe('identity-access:sessions:refresh:repository-reader');
    });

    it('returns stable symbols for equal canonical keys', () => {
        const parts = { bc: 'common', binding: 'clock' } as const;
        const token = createDiToken<object>(parts);

        expect(createDiToken<string>(parts)).toBe(token);
        expect(Symbol.keyFor(token)).toBe('common:clock');
        expect(createDiToken<object>({ bc: 'common', binding: 'logger' })).not.toBe(token);
    });

    it.each([
        '',
        '1starts-with-digit',
        'Uppercase',
        'under_score',
        'has:colon',
        '-leading-hyphen',
        'trailing-',
        'double--hyphen',
        'has whitespace',
        'line\nfeed',
        'line\rcarriage',
        'line\r\nreturn',
        'line\u2028separator',
        'line\u2029separator',
    ])('rejects invalid key segment %j', segment => {
        expect(DiTokenPartsSchema.safeParse({ bc: segment, binding: 'logger' }).success).toBe(false);
    });

    it('rejects unknown descriptor fields rather than silently accepting them', () => {
        expect(DiTokenPartsSchema.safeParse({ bc: 'common', binding: 'clock', extra: true }).success).toBe(false);
    });
});
