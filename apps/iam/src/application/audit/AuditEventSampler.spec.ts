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

import { describe, expect, it, vi } from 'vitest';
import { AuditEventSampler } from './AuditEventSampler';

describe('AuditEventSampler', () => {
    it('admits the first occurrence, counts the repeats inside the window and reports them when it closes', () => {
        const closed = vi.fn();
        const sampler = new AuditEventSampler<string>(closed, 60_000, 10);

        expect(sampler.admit('k', 'label', 1_000)).toBe(true);
        expect(sampler.admit('k', 'label', 2_000)).toBe(false);
        expect(sampler.admit('k', 'label', 60_999)).toBe(false);
        expect(closed).not.toHaveBeenCalled();

        expect(sampler.admit('k', 'label', 61_000)).toBe(true);
        expect(closed).toHaveBeenCalledExactlyOnceWith('label', 2);
    });

    it('does not report a window that closed without a repeat', () => {
        const closed = vi.fn();
        const sampler = new AuditEventSampler<string>(closed, 60_000, 10);

        sampler.admit('k', 'label', 0);
        sampler.admit('other', 'label', 70_000);

        expect(closed).not.toHaveBeenCalled();
        expect(sampler.size()).toBe(1);
    });

    it('keeps keys independent', () => {
        const sampler = new AuditEventSampler<string>(() => undefined, 60_000, 10);

        expect(sampler.admit('a', 'x', 0)).toBe(true);
        expect(sampler.admit('b', 'x', 1)).toBe(true);
        expect(sampler.admit('a', 'x', 2)).toBe(false);
    });

    it('stays bounded: at capacity the oldest key is dropped, reported, and may be recorded again', () => {
        const closed = vi.fn();
        const sampler = new AuditEventSampler<string>(closed, 60_000, 2);

        sampler.admit('a', 'A', 0);
        sampler.admit('a', 'A', 1);
        sampler.admit('b', 'B', 2);
        sampler.admit('c', 'C', 3);

        expect(sampler.size()).toBe(2);
        expect(closed).toHaveBeenCalledExactlyOnceWith('A', 1);
        expect(sampler.admit('a', 'A', 4)).toBe(true);
        expect(sampler.size()).toBe(2);
    });

    it('forgets a released key so the next occurrence is recorded', () => {
        const sampler = new AuditEventSampler<string>(() => undefined, 60_000, 10);

        sampler.admit('k', 'label', 0);
        sampler.release('k');

        expect(sampler.admit('k', 'label', 1)).toBe(true);
    });

    it('treats a clock that went backwards as a closed window', () => {
        const sampler = new AuditEventSampler<string>(() => undefined, 60_000, 10);

        sampler.admit('k', 'label', 100_000);

        expect(sampler.admit('k', 'label', 50_000)).toBe(true);
    });

    it('never lets a failing report callback change the outcome', () => {
        const sampler = new AuditEventSampler<string>(() => {
            throw new Error('log unavailable');
        }, 1_000, 10);

        sampler.admit('k', 'label', 0);
        sampler.admit('k', 'label', 1);

        expect(sampler.admit('k', 'label', 1_000)).toBe(true);
    });

    it('rejects invalid bounds', () => {
        expect(() => new AuditEventSampler(() => undefined, 0, 1)).toThrow(RangeError);
        expect(() => new AuditEventSampler(() => undefined, 1, 0)).toThrow(RangeError);
    });
});
