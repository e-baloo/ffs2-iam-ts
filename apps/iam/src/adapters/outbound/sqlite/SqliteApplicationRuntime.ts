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

import { SqliteMigrationRunner } from './SqliteMigrationRunner';
import { IAM_SQLITE_MIGRATIONS } from './SqliteMigrations';
import { SqliteUnitOfWorkAdapter } from './SqliteUnitOfWorkAdapter';

/** Owns the process SQLite connection and refuses startup unless bundled migrations succeed. */
export class SqliteApplicationRuntime {
    private readonly unitOfWork: SqliteUnitOfWorkAdapter<undefined>;

    constructor(filename: string) {
        const unitOfWork = new SqliteUnitOfWorkAdapter(filename, () => undefined);

        try {
            new SqliteMigrationRunner(
                unitOfWork.connectionForInfrastructure,
                IAM_SQLITE_MIGRATIONS
            ).migrate();
        } catch (error) {
            unitOfWork.close();
            throw error;
        }

        this.unitOfWork = unitOfWork;
    }

    /** NestJS invokes this after application shutdown; repeated calls are safe. */
    onApplicationShutdown(): void {
        this.unitOfWork.close();
    }
}
