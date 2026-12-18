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
import { ConsoleAuditSamplingLoggerAdapter } from './ConsoleAuditSamplingLoggerAdapter';

describe('ConsoleAuditSamplingLoggerAdapter', () => {
    it('writes only the action, reason, count and window', () => {
        const lines: string[] = [];

        new ConsoleAuditSamplingLoggerAdapter(line => lines.push(line)).logSuppressed({
            action: 'authorization.decision_denied',
            reasonCode: 'explicit-deny',
            suppressed: 7,
            windowMs: 60_000,
        });

        expect(lines.map(line => JSON.parse(line))).toEqual([
            {
                component: 'iam',
                type: 'audit-events-suppressed',
                action: 'authorization.decision_denied',
                reasonCode: 'explicit-deny',
                suppressed: 7,
                windowMs: 60_000,
            },
        ]);
    });

    it('ignores a non-approved pair or an empty count and never throws', () => {
        const lines: string[] = [];
        const logger = new ConsoleAuditSamplingLoggerAdapter(line => lines.push(line));

        logger.logSuppressed({ action: 'machine.token.issued', reasonCode: 'explicit-deny' as never, suppressed: 1, windowMs: 1 });
        logger.logSuppressed({ action: 'machine.token.issued', reasonCode: 'completed', suppressed: 0, windowMs: 1 });

        expect(lines).toEqual([]);
        expect(() =>
            new ConsoleAuditSamplingLoggerAdapter(() => {
                throw new Error('stderr closed');
            }).logSuppressed({ action: 'machine.token.issued', reasonCode: 'completed', suppressed: 1, windowMs: 1 })
        ).not.toThrow();
    });
});
