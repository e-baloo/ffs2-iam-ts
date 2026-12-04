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
import { Injectable } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { FastifyAdapter } from '@nestjs/platform-fastify';
import { describe, expect, it } from 'vitest';
import { AppModule } from '../app.module';

@Injectable()
class MetadataDependency {}

@Injectable()
class MetadataConsumer {
    constructor(readonly dependency: MetadataDependency) {}
}

describe('IAM HTTP bootstrap', () => {
    it('serves liveness through the NestJS Fastify adapter', async () => {
        const testingModule = await Test.createTestingModule({ imports: [AppModule] }).compile();
        const app = testingModule.createNestApplication(new FastifyAdapter());

        await app.init();

        try {
            const response = await app.getHttpAdapter().getInstance().inject({ method: 'GET', url: '/health/live' });

            expect(response.statusCode).toBe(200);
            expect(response.json()).toEqual({ status: 'ok' });
        } finally {
            await app.close();
        }
    });

    it('emits NestJS constructor type metadata in the Vitest transform', () => {
        expect(Reflect.getMetadata('design:paramtypes', MetadataConsumer)).toEqual([MetadataDependency]);
    });
});
