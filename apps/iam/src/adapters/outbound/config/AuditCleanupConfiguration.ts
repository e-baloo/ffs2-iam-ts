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

const MIN_INTERVAL_SECONDS = 60;
const MAX_INTERVAL_SECONDS = 86_400;
export const DEFAULT_AUDIT_CLEANUP_INTERVAL_SECONDS = 3_600;

export type AuditCleanupConfiguration = Readonly<{ intervalSeconds: number }>;

const INVALID_CONFIGURATION_MESSAGE = 'The audit cleanup configuration is invalid.';

/**
 * Reads the optional audit-retention cleanup cadence. The cleanup runs by default; the retention itself is the
 * global `bc-audit` setting, not an environment variable. A malformed value fails startup without echoing it.
 */
export const readAuditCleanupConfiguration = (environment: NodeJS.ProcessEnv = process.env): AuditCleanupConfiguration => {
    const interval = environment.IAM_AUDIT_CLEANUP_INTERVAL_SECONDS;
    const intervalSeconds =
        interval === undefined ? DEFAULT_AUDIT_CLEANUP_INTERVAL_SECONDS : /^[0-9]{1,6}$/.test(interval) ? Number(interval) : Number.NaN;

    if (!Number.isInteger(intervalSeconds) || intervalSeconds < MIN_INTERVAL_SECONDS || intervalSeconds > MAX_INTERVAL_SECONDS) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    return Object.freeze({ intervalSeconds });
};
