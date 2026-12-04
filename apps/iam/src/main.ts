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

import 'reflect-metadata';
import { FastifyAdapter } from '@nestjs/platform-fastify';
import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';

const port = readPort(process.env.PORT);
const app = await NestFactory.create(AppModule, new FastifyAdapter(), { bufferLogs: true });

app.enableShutdownHooks();
await app.listen(port, '0.0.0.0');

function readPort(value: string | undefined): number {
    const portValue = value === undefined ? 3000 : Number(value);

    if (!Number.isSafeInteger(portValue) || portValue < 1 || portValue > 65_535) {
        throw new Error('PORT must be an integer from 1 to 65535.');
    }

    return portValue;
}
