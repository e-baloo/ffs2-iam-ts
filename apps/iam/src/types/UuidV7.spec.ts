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
import { InvalidUuidV7Error, parseUuidV7, UuidV7Schema } from './UuidV7';

describe('UUIDv7 technical identifier', () => {
    it('accepts RFC UUIDv7 version and variant while preserving the provided spelling', () => {
        const uuid = '018f47a2-7b3c-7def-8abc-1234567890ab';

        expect(parseUuidV7(uuid)).toBe(uuid);
        expect(parseUuidV7(uuid.toUpperCase())).toBe(uuid.toUpperCase());
    });

    it.each([
        '018f47a2-7b3c-4def-8abc-1234567890ab',
        '018f47a2-7b3c-7def-7abc-1234567890ab',
        '018f47a2-7b3c-7def-8abc-1234567890ab\n',
        'not-a-uuid',
    ])('rejects invalid UUIDv7 value %s without echoing it in the error', value => {
        expect(UuidV7Schema.safeParse(value).success).toBe(false);
        expect(() => parseUuidV7(value)).toThrow(InvalidUuidV7Error);
        expect(() => parseUuidV7(value)).toThrow('UUIDv7 is not valid.');
    });
});
