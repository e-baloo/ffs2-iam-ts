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
import { NestFactory } from '@nestjs/core';
import { FastifyAdapter } from '@nestjs/platform-fastify';
import type { INestApplication } from '@nestjs/common';
import { createIamModule } from '../app.module';
import { publishApiDocumentation } from '../adapters/inbound/http/ApiDocumentation';
import { buildIamOpenApiDocument } from '../adapters/inbound/http/IamOpenApiDocument';
import { readOpenApiPublicationConfiguration } from '../adapters/outbound/config/OpenApiPublicationConfiguration';
import { selectShutdownSignals } from '../adapters/outbound/config/ShutdownSignalConfiguration';
import { DEFAULT_PORTS, roleServesHttp, type IamProcessRole } from './ProcessRole';

/**
 * Starts one process role and returns once it listens (ADR-101). Every role listens on `PORT` (default per role,
 * see `DEFAULT_PORTS`) and answers `/health/live` and `/health/ready`; only `api` and `all` also mount the business
 * routes and the API documentation. The `grpc` role binds its mutual-TLS port from its own manifest on top of that.
 */
export const startIamProcess = async (role: IamProcessRole): Promise<INestApplication> => {
    const port = readPort(process.env.PORT, DEFAULT_PORTS[role]);
    const openApi = roleServesHttp(role) ? readOpenApiPublicationConfiguration() : undefined;
    const app = await NestFactory.create(createIamModule(role), new FastifyAdapter(), { bufferLogs: true });

    app.enableShutdownHooks(selectShutdownSignals(process.env));

    if (openApi !== undefined) {
        publishApiDocumentation(app, openApi.enabled ? buildIamOpenApiDocument() : {}, openApi.enabled);
    }

    await app.listen(port, '0.0.0.0');

    return app;
};

const readPort = (value: string | undefined, fallback: number): number => {
    const portValue = value === undefined ? fallback : Number(value);

    if (!Number.isSafeInteger(portValue) || portValue < 1 || portValue > 65_535) {
        throw new Error('PORT must be an integer from 1 to 65535.');
    }

    return portValue;
};
