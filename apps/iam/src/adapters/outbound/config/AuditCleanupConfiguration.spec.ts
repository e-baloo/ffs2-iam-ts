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
import { DEFAULT_AUDIT_CLEANUP_INTERVAL_SECONDS, readAuditCleanupConfiguration } from './AuditCleanupConfiguration';

describe('readAuditCleanupConfiguration', () => {
    it('is active by default with an hourly interval and reads a valid override', () => {
        expect(readAuditCleanupConfiguration({})).toEqual({ intervalSeconds: DEFAULT_AUDIT_CLEANUP_INTERVAL_SECONDS });
        expect(DEFAULT_AUDIT_CLEANUP_INTERVAL_SECONDS).toBe(3_600);
        expect(readAuditCleanupConfiguration({ IAM_AUDIT_CLEANUP_INTERVAL_SECONDS: '60' })).toEqual({ intervalSeconds: 60 });
        expect(readAuditCleanupConfiguration({ IAM_AUDIT_CLEANUP_INTERVAL_SECONDS: '86400' })).toEqual({ intervalSeconds: 86_400 });
    });

    it.each(['59', '86401', '1.5', ' 60', 'abc', '', '-60'])('rejects %j without echoing the value', value => {
        expect(() => readAuditCleanupConfiguration({ IAM_AUDIT_CLEANUP_INTERVAL_SECONDS: value })).toThrow(
            'The audit cleanup configuration is invalid.'
        );
    });
});
