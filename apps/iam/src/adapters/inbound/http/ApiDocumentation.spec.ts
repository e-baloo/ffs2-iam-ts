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
import { FastifyAdapter } from '@nestjs/platform-fastify';
import { Test } from '@nestjs/testing';
import { describe, expect, it } from 'vitest';
import { AppModule } from '../../../app.module';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { API_DOCUMENTATION_PATH, OPENAPI_DOCUMENT_PATH, publishApiDocumentation } from './ApiDocumentation';
import { buildIamOpenApiDocument } from './IamOpenApiDocument';

type Injector = {
    inject(request: { method: string; url: string; headers?: Record<string, string> }): Promise<{
        statusCode: number;
        body: string;
        headers: Record<string, unknown>;
    }>;
};

const startApplication = async (enabled: boolean) => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-api-docs-test-'));
    const testingModule = await Test.createTestingModule({ imports: [AppModule] })
        .overrideProvider(IAM_DI_TOKENS.SQLITE_DATABASE_PATH)
        .useValue(join(directory, 'iam.sqlite'))
        .overrideProvider(IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_SIGNER)
        .useValue(null)
        .overrideProvider(IAM_DI_TOKENS.KEYCLOAK_HUMAN_LOGIN_FLOW)
        .useValue(null)
        .compile();
    const app = testingModule.createNestApplication(new FastifyAdapter());

    publishApiDocumentation(app, buildIamOpenApiDocument(), enabled);
    await app.init();
    await app.getHttpAdapter().getInstance().ready();

    return {
        server: app.getHttpAdapter().getInstance() as Injector,
        stop: async () => {
            await app.close();
            rmSync(directory, { recursive: true, force: true });
        },
    };
};

describe('API documentation publication (R40, ADR-030)', () => {
    it('serves the generated document and Swagger UI without any credential, with a restrictive policy', async () => {
        const { server, stop } = await startApplication(true);

        try {
            const document = await server.inject({ method: 'GET', url: OPENAPI_DOCUMENT_PATH });

            expect(document.statusCode).toBe(200);
            expect(String(document.headers['content-type'])).toContain('application/json');
            expect(JSON.parse(document.body)).toEqual(JSON.parse(JSON.stringify(buildIamOpenApiDocument())));
            expect(document.headers['content-security-policy']).toContain("default-src 'none'");
            expect(document.headers['x-content-type-options']).toBe('nosniff');

            const page = await server.inject({ method: 'GET', url: `${API_DOCUMENTATION_PATH}/` });

            expect(page.statusCode).toBe(200);
            expect(String(page.headers['content-type'])).toContain('text/html');
            expect(page.body).toContain('swagger-ui');
            expect(page.headers['content-security-policy']).toContain("script-src 'self'");
            expect(page.body).not.toMatch(/<script>[^<]*\S/);

            const assets = [...page.body.matchAll(/(?:src|href)="([^"]+\.(?:js|css))"/g)].map((match) => match[1] ?? '');

            expect(assets.length).toBeGreaterThan(0);

            for (const asset of assets) {
                const response = await server.inject({ method: 'GET', url: new URL(asset, `http://iam.test${API_DOCUMENTATION_PATH}/`).pathname });

                expect(response.statusCode, asset).toBe(200);
            }
        } finally {
            await stop();
        }
    });

    it('keeps every other route out of the documentation policy and publishes nothing when disabled', async () => {
        const { server, stop } = await startApplication(false);

        try {
            for (const url of [OPENAPI_DOCUMENT_PATH, API_DOCUMENTATION_PATH, `${API_DOCUMENTATION_PATH}/`, '/openapi.json']) {
                const response = await server.inject({ method: 'GET', url });

                expect(response.statusCode, url).toBe(404);
            }

            const live = await server.inject({ method: 'GET', url: '/health/live' });

            expect(live.statusCode).toBe(200);
            expect(live.headers['content-security-policy']).toBeUndefined();
        } finally {
            await stop();
        }
    });

    it('never describes a credential value, only the way to present one', async () => {
        const text = JSON.stringify(buildIamOpenApiDocument());

        expect(text).not.toMatch(/eyJ[A-Za-z0-9_-]{10,}/);
        expect(text).not.toMatch(/"(password|client_secret|clientSecret)"\s*:\s*"[^"]+"/);
    });
});
