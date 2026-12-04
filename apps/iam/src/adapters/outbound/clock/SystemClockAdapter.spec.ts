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

import { afterEach, describe, expect, it, vi } from 'vitest';
import { SystemClockAdapter } from './SystemClockAdapter';

describe('SystemClockAdapter', () => {
    afterEach(() => vi.restoreAllMocks());

    it('returns a branded whole Unix second, discarding sub-second precision', () => {
        vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-03-01T12:34:56.789Z'));

        expect(new SystemClockAdapter().now()).toBe(Date.parse('2026-03-01T12:34:56Z') / 1_000);
    });
});
