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

import { readSqliteDatabasePath } from '../adapters/outbound/config/SqliteDatabasePathConfiguration';
import { SqliteApplicationRuntime } from '../adapters/outbound/sqlite/SqliteApplicationRuntime';

/**
 * The one-shot schema run (ADR-101): opens the database, applies the bundled migrations and closes it. The other
 * process roles refuse to start until it has run, so two processes never migrate the same file at once. A failure
 * throws a generic migration error (version and reason, never SQL or a path), which ends the process non-zero.
 */
export const migrateIamSchema = (environment: NodeJS.ProcessEnv = process.env): void => {
    new SqliteApplicationRuntime(readSqliteDatabasePath(environment), undefined, undefined, 'migrate').onApplicationShutdown();
    process.stderr.write(`${JSON.stringify({ component: 'iam', type: 'schema-migrated' })}\n`);
};
