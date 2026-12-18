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
import { ReadinessMonitor } from './ReadinessMonitor';

describe('ReadinessMonitor', () => {
    it('is ready with no check or while every check passes, without journaling', () => {
        const lines: string[] = [];

        expect(new ReadinessMonitor([], line => lines.push(line)).evaluate()).toBe(true);
        expect(new ReadinessMonitor([{ name: 'database', isReady: () => true }], line => lines.push(line)).evaluate()).toBe(true);
        expect(lines).toEqual([]);
    });

    it('is not ready when a check fails or throws, and journals each change of state once with the check names', () => {
        const lines: string[] = [];
        let database = true;
        let scheduler = true;
        const monitor = new ReadinessMonitor(
            [
                { name: 'database', isReady: () => database },
                {
                    name: 'scheduler',
                    isReady: () => {
                        if (!scheduler) {
                            throw new Error('secret detail');
                        }

                        return true;
                    },
                },
            ],
            line => lines.push(line)
        );

        expect(monitor.evaluate()).toBe(true);
        database = false;
        scheduler = false;
        expect(monitor.evaluate()).toBe(false);
        expect(monitor.evaluate()).toBe(false);
        expect(lines).toEqual([JSON.stringify({ component: 'iam', type: 'readiness-changed', ready: false, failing: ['database', 'scheduler'] })]);

        database = true;
        scheduler = true;
        expect(monitor.evaluate()).toBe(true);
        expect(monitor.evaluate()).toBe(true);
        expect(lines).toHaveLength(2);
        expect(lines[1]).toBe(JSON.stringify({ component: 'iam', type: 'readiness-changed', ready: true, failing: [] }));
        expect(lines.join()).not.toContain('secret');
    });

    it('keeps answering when the journal itself fails', () => {
        const monitor = new ReadinessMonitor([{ name: 'database', isReady: () => false }], () => {
            throw new Error('stderr closed');
        });

        expect(monitor.evaluate()).toBe(false);
    });
});
