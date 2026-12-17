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
import { DEFAULT_SESSION_CLEANUP_INTERVAL_SECONDS, readSessionCleanupConfiguration } from './SessionCleanupConfiguration';

const INVALID = 'The session cleanup configuration is invalid.';

describe('readSessionCleanupConfiguration', () => {
    it('is active by default with an hourly interval and no explicit retention', () => {
        expect(readSessionCleanupConfiguration({})).toEqual({
            retention: undefined,
            intervalSeconds: DEFAULT_SESSION_CLEANUP_INTERVAL_SECONDS,
        });
        expect(DEFAULT_SESSION_CLEANUP_INTERVAL_SECONDS).toBe(3_600);
    });

    it('reads the interval and the raw retention, leaving the duration policy to composition', () => {
        expect(
            readSessionCleanupConfiguration({ IAM_SESSION_CLEANUP_INTERVAL_SECONDS: '60', IAM_SESSION_CLEANUP_RETENTION: 'P3D' })
        ).toEqual({ retention: 'P3D', intervalSeconds: 60 });
        expect(readSessionCleanupConfiguration({ IAM_SESSION_CLEANUP_INTERVAL_SECONDS: '86400' }).intervalSeconds).toBe(86_400);
    });

    it.each([
        { IAM_SESSION_CLEANUP_INTERVAL_SECONDS: '59' },
        { IAM_SESSION_CLEANUP_INTERVAL_SECONDS: '86401' },
        { IAM_SESSION_CLEANUP_INTERVAL_SECONDS: '1.5' },
        { IAM_SESSION_CLEANUP_INTERVAL_SECONDS: ' 60' },
        { IAM_SESSION_CLEANUP_INTERVAL_SECONDS: 'abc' },
        { IAM_SESSION_CLEANUP_INTERVAL_SECONDS: '' },
        { IAM_SESSION_CLEANUP_RETENTION: '' },
        { IAM_SESSION_CLEANUP_RETENTION: ' P7D' },
        { IAM_SESSION_CLEANUP_RETENTION: `P${'1'.repeat(70)}D` },
    ])('rejects %j without echoing the value', environment => {
        expect(() => readSessionCleanupConfiguration(environment)).toThrow(INVALID);
    });
});
