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

import { performance } from 'node:perf_hooks';

export type CacheVersion = string | number | bigint;

export type CacheLookup<Value> =
    | { readonly hit: false }
    | { readonly hit: true; readonly value: Value };

export interface BoundedVersionedCacheOptions {
    readonly capacity: number;
    readonly maxAgeMs: number;
    /** A monotonic clock, injectable for deterministic tests. */
    readonly now?: () => number;
}

interface CacheEntry<Value, Version extends CacheVersion> {
    readonly value: Value;
    readonly version: Version;
    readonly loadedAtMs: number;
}

const MISS: CacheLookup<never> = Object.freeze({ hit: false });

/**
 * Bounded process-local LRU cache with an explicit maximum age and version
 * checks. It is an accelerator only: callers must still validate authoritative
 * state before using cached material to make a protected-request decision.
 * Callers should use complete, non-secret context keys and must never use raw
 * JWTs or other credentials as keys.
 */
export class BoundedVersionedCache<Key, Value, Version extends CacheVersion> {
    private readonly entries = new Map<Key, CacheEntry<Value, Version>>();
    private readonly now: () => number;

    constructor(private readonly options: BoundedVersionedCacheOptions) {
        if (!Number.isSafeInteger(options.capacity) || options.capacity < 1) {
            throw new TypeError('Cache capacity must be a positive safe integer.');
        }

        if (!Number.isSafeInteger(options.maxAgeMs) || options.maxAgeMs < 1) {
            throw new TypeError('Cache maximum age must be a positive safe integer.');
        }

        this.now = options.now ?? (() => performance.now());
    }

    get size(): number {
        return this.entries.size;
    }

    /**
     * Returns a hit only when both the configured age and caller-supplied
     * current version still match. A stale hit is removed immediately.
     */
    get(key: Key, currentVersion: Version): CacheLookup<Value> {
        const entry = this.entries.get(key);

        if (entry === undefined) {
            return MISS;
        }

        const nowMs = this.readNow();

        if (
            nowMs < entry.loadedAtMs ||
            nowMs - entry.loadedAtMs >= this.options.maxAgeMs ||
            !Object.is(entry.version, currentVersion)
        ) {
            this.entries.delete(key);
            return MISS;
        }

        // Map insertion order is the LRU order; refresh this entry on a hit.
        this.entries.delete(key);
        this.entries.set(key, entry);

        return { hit: true, value: entry.value };
    }

    /**
     * Adds a value only if a synchronous version read still matches the
     * version observed when loading began. This fences a late load after a
     * revocation or permission change. A failed fence also removes any older
     * value for the same key.
     */
    setIfVersionCurrent(
        key: Key,
        value: Value,
        observedVersion: Version,
        readCurrentVersion: () => Version
    ): boolean {
        let currentVersion: Version;

        try {
            currentVersion = readCurrentVersion();
        } catch (error) {
            this.entries.delete(key);
            throw error;
        }

        if (!Object.is(observedVersion, currentVersion)) {
            this.entries.delete(key);
            return false;
        }

        let nowMs: number;

        try {
            nowMs = this.readNow();
        } catch (error) {
            this.entries.delete(key);
            throw error;
        }

        this.removeExpiredEntries(nowMs);
        this.entries.delete(key);
        this.entries.set(key, { value, version: observedVersion, loadedAtMs: nowMs });

        while (this.entries.size > this.options.capacity) {
            const leastRecentlyUsed = this.entries.keys().next();

            if (leastRecentlyUsed.done) {
                break;
            }

            this.entries.delete(leastRecentlyUsed.value);
        }

        return true;
    }

    delete(key: Key): boolean {
        return this.entries.delete(key);
    }

    clear(): void {
        this.entries.clear();
    }

    private removeExpiredEntries(nowMs: number): void {
        for (const [key, entry] of this.entries) {
            if (nowMs < entry.loadedAtMs || nowMs - entry.loadedAtMs >= this.options.maxAgeMs) {
                this.entries.delete(key);
            }
        }
    }

    private readNow(): number {
        const nowMs = this.now();

        if (!Number.isFinite(nowMs) || nowMs < 0) {
            throw new TypeError('Cache clock returned an invalid monotonic time.');
        }

        return nowMs;
    }
}
