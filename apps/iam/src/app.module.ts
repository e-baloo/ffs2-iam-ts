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

import { Module } from '@nestjs/common';
import { Iso8601DurationParserAdapter } from './adapters/outbound/durations/Iso8601DurationParserAdapter';
import { SqliteApplicationRuntime } from './adapters/outbound/sqlite/SqliteApplicationRuntime';
import { COMMON_DI_TOKENS, IAM_DI_TOKENS } from './application/ports/di/tokens';
import { HealthController } from './health/HealthController';

const DEFAULT_SQLITE_DATABASE_PATH = '/var/lib/iam/iam.sqlite';

const readSqliteDatabasePath = (): string => {
    const configuredPath = process.env.IAM_DATABASE_PATH;

    if (configuredPath === undefined) {
        return DEFAULT_SQLITE_DATABASE_PATH;
    }

    if (configuredPath.trim().length === 0) {
        throw new Error('IAM_DATABASE_PATH must not be empty.');
    }

    return configuredPath;
};

@Module({
    controllers: [HealthController],
    providers: [
        { provide: COMMON_DI_TOKENS.DURATION_PARSER, useClass: Iso8601DurationParserAdapter },
        { provide: IAM_DI_TOKENS.SQLITE_DATABASE_PATH, useFactory: readSqliteDatabasePath },
        {
            provide: IAM_DI_TOKENS.SQLITE_RUNTIME,
            inject: [IAM_DI_TOKENS.SQLITE_DATABASE_PATH],
            useFactory: (filename: string): SqliteApplicationRuntime => new SqliteApplicationRuntime(filename),
        },
        { provide: IAM_DI_TOKENS.OUTBOX_DELIVERY, useExisting: IAM_DI_TOKENS.SQLITE_RUNTIME },
    ],
})
export class AppModule {}
