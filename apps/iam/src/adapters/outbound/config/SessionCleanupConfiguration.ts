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
export const DEFAULT_SESSION_CLEANUP_INTERVAL_SECONDS = 3_600;

export type SessionCleanupConfiguration = Readonly<{
    /** Raw ISO 8601 retention, validated against its duration policy where the service is composed. */
    retention: string | undefined;
    intervalSeconds: number;
}>;

const INVALID_CONFIGURATION_MESSAGE = 'The session cleanup configuration is invalid.';

/**
 * Reads the optional local session cleanup settings. The cleanup runs by default; both variables only tune it.
 * A malformed value fails startup without echoing it.
 */
export const readSessionCleanupConfiguration = (
    environment: NodeJS.ProcessEnv = process.env
): SessionCleanupConfiguration => {
    const interval = environment.IAM_SESSION_CLEANUP_INTERVAL_SECONDS;
    const retention = environment.IAM_SESSION_CLEANUP_RETENTION;
    const intervalSeconds =
        interval === undefined ? DEFAULT_SESSION_CLEANUP_INTERVAL_SECONDS : /^[0-9]{1,6}$/.test(interval) ? Number(interval) : Number.NaN;

    if (
        !Number.isInteger(intervalSeconds) ||
        intervalSeconds < MIN_INTERVAL_SECONDS ||
        intervalSeconds > MAX_INTERVAL_SECONDS ||
        (retention !== undefined && (retention.length === 0 || retention.length > 64 || retention !== retention.trim()))
    ) {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    return Object.freeze({ retention, intervalSeconds });
};
