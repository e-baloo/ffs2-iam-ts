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

const DEFAULT_SQLITE_DATABASE_PATH = '/var/lib/iam/iam.sqlite';

/** `IAM_DATABASE_PATH` or the container default; every process role and the migration run read the same file. */
export const readSqliteDatabasePath = (environment: NodeJS.ProcessEnv = process.env): string => {
    const configuredPath = environment.IAM_DATABASE_PATH;

    if (configuredPath === undefined) {
        return DEFAULT_SQLITE_DATABASE_PATH;
    }

    if (configuredPath.trim().length === 0) {
        throw new Error('IAM_DATABASE_PATH must not be empty.');
    }

    return configuredPath;
};
