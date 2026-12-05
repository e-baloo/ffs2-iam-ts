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
import { BoundedVersionedCache } from './BoundedVersionedCache';

describe('BoundedVersionedCache', () => {
    it('serves a value only while its version matches', () => {
        const cache = createCache();

        expect(cache.setIfVersionCurrent('session-a', { allowed: true }, 4, () => 4)).toBe(true);
        expect(cache.get('session-a', 4)).toEqual({ hit: true, value: { allowed: true } });
        expect(cache.get('session-a', 5)).toEqual({ hit: false });
        expect(cache.size).toBe(0);
    });

    it('rejects a late load when the authoritative version changed during loading', () => {
        const cache = createCache();

        expect(cache.setIfVersionCurrent('session-a', { allowed: true }, 4, () => 5)).toBe(false);
        expect(cache.get('session-a', 5)).toEqual({ hit: false });
    });

    it('expires entries at the maximum-age boundary', () => {
        let nowMs = 100;
        const cache = createCache({ now: () => nowMs, maxAgeMs: 50 });

        cache.setIfVersionCurrent('session-a', 'cached', 'v1', () => 'v1');
        nowMs = 149;
        expect(cache.get('session-a', 'v1')).toEqual({ hit: true, value: 'cached' });
        nowMs = 150;
        expect(cache.get('session-a', 'v1')).toEqual({ hit: false });
    });

    it('fails closed if the monotonic clock moves backwards', () => {
        let nowMs = 100;
        const cache = createCache({ now: () => nowMs });

        cache.setIfVersionCurrent('session-a', 'cached', 1, () => 1);
        nowMs = 99;

        expect(cache.get('session-a', 1)).toEqual({ hit: false });
    });

    it('enforces capacity with least-recently-used eviction', () => {
        const cache = createCache({ capacity: 2 });

        cache.setIfVersionCurrent('a', 'A', 1, () => 1);
        cache.setIfVersionCurrent('b', 'B', 1, () => 1);
        expect(cache.get('a', 1)).toEqual({ hit: true, value: 'A' });
        cache.setIfVersionCurrent('c', 'C', 1, () => 1);

        expect(cache.get('b', 1)).toEqual({ hit: false });
        expect(cache.get('a', 1)).toEqual({ hit: true, value: 'A' });
        expect(cache.get('c', 1)).toEqual({ hit: true, value: 'C' });
        expect(cache.size).toBe(2);
    });

    it('removes an existing value if the version recheck fails or cannot be read', () => {
        const cache = createCache();

        cache.setIfVersionCurrent('session-a', 'old', 1, () => 1);
        expect(cache.setIfVersionCurrent('session-a', 'late', 1, () => 2)).toBe(false);
        expect(cache.get('session-a', 1)).toEqual({ hit: false });

        cache.setIfVersionCurrent('session-a', 'old', 1, () => 1);
        expect(() =>
            cache.setIfVersionCurrent('session-a', 'late', 1, () => {
                throw new Error('version source unavailable');
            })
        ).toThrow('version source unavailable');
        expect(cache.get('session-a', 1)).toEqual({ hit: false });
    });

    it('rejects invalid capacity and maximum age', () => {
        expect(() => createCache({ capacity: 0 })).toThrow('Cache capacity');
        expect(() => createCache({ maxAgeMs: 0 })).toThrow('Cache maximum age');
    });
});

const createCache = (overrides: {
    readonly capacity?: number;
    readonly maxAgeMs?: number;
    readonly now?: () => number;
} = {}): BoundedVersionedCache<string, unknown, string | number> =>
    new BoundedVersionedCache({
        capacity: overrides.capacity ?? 10,
        maxAgeMs: overrides.maxAgeMs ?? 1_000,
        now: overrides.now ?? (() => 100),
    });
