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
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Injectable } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { FastifyAdapter } from '@nestjs/platform-fastify';
import { describe, expect, it } from 'vitest';
import { AppModule } from '../app.module';
import { COMMON_DI_TOKENS, IAM_DI_TOKENS } from '../application/ports/di/tokens';
import { HealthLiveResponseSchema, HealthReadyResponseSchema } from '../contracts/http/HealthHttpContract';

const createTestingModule = async () => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-health-test-'));
    const testingModule = await Test.createTestingModule({ imports: [AppModule] })
        .overrideProvider(IAM_DI_TOKENS.SQLITE_DATABASE_PATH)
        .useValue(join(directory, 'iam.sqlite'))
        .overrideProvider(IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_SIGNER)
        .useValue(null)
        .overrideProvider(IAM_DI_TOKENS.KEYCLOAK_HUMAN_LOGIN_FLOW)
        .useValue(null)
        .compile();

    return {
        testingModule,
        cleanup: () => rmSync(directory, { recursive: true, force: true }),
    };
};

@Injectable()
class MetadataDependency {}

@Injectable()
class MetadataConsumer {
    constructor(readonly dependency: MetadataDependency) {}
}

describe('IAM HTTP bootstrap', () => {
    it('serves liveness through the NestJS Fastify adapter', async () => {
        const { testingModule, cleanup } = await createTestingModule();
        const app = testingModule.createNestApplication(new FastifyAdapter());

        await app.init();

        try {
            const response = await app.getHttpAdapter().getInstance().inject({ method: 'GET', url: '/health/live' });

            expect(response.statusCode).toBe(200);
            expect(response.json()).toEqual({ status: 'ok' });
            expect(HealthLiveResponseSchema.safeParse(response.json()).success).toBe(true);
        } finally {
            await app.close();
            cleanup();
        }
    });

    it('serves readiness after application database migrations have run', async () => {
        const { testingModule, cleanup } = await createTestingModule();
        const app = testingModule.createNestApplication(new FastifyAdapter());

        await app.init();

        try {
            const response = await app.getHttpAdapter().getInstance().inject({ method: 'GET', url: '/health/ready' });

            expect(response.statusCode).toBe(200);
            expect(response.json()).toEqual({ status: 'ready' });
            expect(HealthReadyResponseSchema.safeParse(response.json()).success).toBe(true);
        } finally {
            await app.close();
            cleanup();
        }
    });

    it('binds the duration parser port to the ISO 8601 adapter', async () => {
        const { testingModule, cleanup } = await createTestingModule();

        try {
            expect(testingModule.get(COMMON_DI_TOKENS.DURATION_PARSER).parse('P1W2D')).toMatchObject({
                weeks: 1,
                days: 2,
            });
        } finally {
            await testingModule.close();
            cleanup();
        }
    });

    it('binds the global audit cleanup service to its config, clock and SQLite maintenance ports', async () => {
        const { testingModule, cleanup } = await createTestingModule();

        try {
            const result = await testingModule.get(IAM_DI_TOKENS.AUDIT_RETENTION_CLEANUP).runOnce();

            expect(result).toEqual({ scanned: 0, eligible: 0, deleted: 0 });
        } finally {
            await testingModule.close();
            cleanup();
        }
    });

    it('emits NestJS constructor type metadata in the Vitest transform', () => {
        expect(Reflect.getMetadata('design:paramtypes', MetadataConsumer)).toEqual([MetadataDependency]);
    });
});
