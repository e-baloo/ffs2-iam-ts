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
import { Controller, Get, UseGuards } from '@nestjs/common';
import { FastifyAdapter } from '@nestjs/platform-fastify';
import { Test } from '@nestjs/testing';
import { describe, expect, it, vi } from 'vitest';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import {
    AuthorizedMachine,
    MachineOperationGuard,
    RequireMachineOperation,
    type AuthorizedMachinePrincipal,
} from './MachineOperationGuard';

const ACCESS_TOKEN = 'header.payload.signature';
const BEARER = { authorization: `Bearer ${ACCESS_TOKEN}` };
const RESOURCE = 'https://api.billing.example.test';
const PRINCIPAL = Object.freeze({
    servicePrincipalId: 'sp-1',
    bindingId: 'binding-1',
    customerId: '1000000001',
    tokenId: 'token-1',
});

@Controller('probe')
@UseGuards(MachineOperationGuard)
class ProbeController {
    @Get('customer')
    @RequireMachineOperation({ expectedResource: RESOURCE, permissionId: 'bc-billing:invoice.read', target: { kind: 'customer' } })
    customer(@AuthorizedMachine() principal: AuthorizedMachinePrincipal | undefined) {
        return { principal };
    }

    @Get('tenants/:tenantId')
    @RequireMachineOperation({
        expectedResource: RESOURCE,
        permissionId: 'bc-billing:invoice.write',
        target: { kind: 'tenant', param: 'tenantId' },
    })
    tenant() {
        return { ok: true };
    }

    @Get('undeclared')
    undeclared() {
        return { reached: true };
    }

    @Get('bad-resource')
    @RequireMachineOperation({ expectedResource: 'has space', permissionId: 'bc-billing:invoice.read', target: { kind: 'customer' } })
    badResource() {
        return { reached: true };
    }
}

describe('MachineOperationGuard', () => {
    it('lets an allowed machine through, using the audience declared in code and handing over identifiers only', async () => {
        const authorizer = createAuthorizer();
        const app = await createApp(authorizer);

        try {
            const response = await get(app, '/probe/customer', { ...BEARER, 'x-expected-resource': 'https://evil.example' });

            expect(response.statusCode).toBe(200);
            expect(response.json()).toEqual({ principal: PRINCIPAL });
            expect(response.headers['cache-control']).toContain('no-store');
            expect(response.body).not.toContain(ACCESS_TOKEN);
            expect(authorizer.execute).toHaveBeenCalledExactlyOnceWith({
                accessToken: ACCESS_TOKEN,
                expectedResource: RESOURCE,
                permissionId: 'bc-billing:invoice.read',
                target: { kind: 'customer' },
            });
        } finally {
            await app.close();
        }
    });

    it('resolves a tenant target from the declared route parameter only', async () => {
        const authorizer = createAuthorizer();
        const app = await createApp(authorizer);

        try {
            expect((await get(app, '/probe/tenants/tenant-7', BEARER)).statusCode).toBe(200);
            expect(authorizer.execute).toHaveBeenCalledExactlyOnceWith({
                accessToken: ACCESS_TOKEN,
                expectedResource: RESOURCE,
                permissionId: 'bc-billing:invoice.write',
                target: { kind: 'tenant', tenantId: 'tenant-7' },
            });
            expect((await get(app, `/probe/tenants/${'x'.repeat(65)}`, BEARER)).statusCode).toBe(400);
            expect(authorizer.execute).toHaveBeenCalledOnce();
        } finally {
            await app.close();
        }
    });

    it('answers 401 with a Bearer challenge for a missing, malformed or unverified token', async () => {
        const authorizer = createAuthorizer();
        const app = await createApp(authorizer);

        try {
            for (const authorization of [undefined, 'Basic abc', 'Bearer', 'Bearer a b', 'bearer abc']) {
                const response = await get(app, '/probe/customer', authorization === undefined ? {} : { authorization });

                expect(response.statusCode).toBe(401);
                expect(response.headers['www-authenticate']).toBe('Bearer');
                expect(response.json()).toEqual({ error: 'unauthenticated' });
            }

            expect(authorizer.execute).not.toHaveBeenCalled();

            authorizer.execute.mockResolvedValueOnce({ status: 'unauthenticated' });
            const unverified = await get(app, '/probe/customer', BEARER);

            expect(unverified.statusCode).toBe(401);
            expect(unverified.headers['www-authenticate']).toBe('Bearer');
        } finally {
            await app.close();
        }
    });

    it('answers a generic 403 for every denial, 400 for an invalid request and a retryable 503 for a temporary failure', async () => {
        const authorizer = createAuthorizer();
        const app = await createApp(authorizer);

        try {
            for (const reason of ['permission-unknown', 'permission-not-for-audience', 'permission-not-approved', 'token-scope-not-granted', 'tenant-unavailable']) {
                authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason });
                const response = await get(app, '/probe/customer', BEARER);

                expect(response.statusCode).toBe(403);
                expect(response.json()).toEqual({ error: 'forbidden' });
                expect(response.body).not.toContain(reason);
            }

            authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'invalid-request' });
            expect((await get(app, '/probe/customer', BEARER)).statusCode).toBe(400);

            authorizer.execute.mockResolvedValueOnce({ status: 'temporarily-unavailable' });
            const unavailable = await get(app, '/probe/customer', BEARER);
            expect(unavailable.statusCode).toBe(503);
            expect(unavailable.json()).toEqual({ error: 'unavailable' });

            authorizer.execute.mockResolvedValueOnce({ status: 'something-new' });
            expect((await get(app, '/probe/customer', BEARER)).statusCode).toBe(403);
        } finally {
            await app.close();
        }
    });

    it('fails closed when the authorizer is absent or throws, and for an undeclared or malformed declaration', async () => {
        const unconfigured = await createApp(null);

        try {
            expect((await get(unconfigured, '/probe/customer', BEARER)).statusCode).toBe(503);
        } finally {
            await unconfigured.close();
        }

        const authorizer = createAuthorizer();
        const app = await createApp(authorizer);

        try {
            authorizer.execute.mockRejectedValueOnce(new Error('database detail'));
            const outage = await get(app, '/probe/customer', BEARER);

            expect(outage.statusCode).toBe(503);
            expect(outage.body).not.toContain('database');

            for (const url of ['/probe/undeclared', '/probe/bad-resource']) {
                const refused = await get(app, url, BEARER);

                expect(refused.statusCode).toBe(403);
                expect(refused.body).not.toContain('reached');
            }

            expect(authorizer.execute).toHaveBeenCalledTimes(1);
        } finally {
            await app.close();
        }
    });
});

const get = (app: Awaited<ReturnType<typeof createApp>>, url: string, headers: Record<string, string>) =>
    app.inject({ method: 'GET', url, headers });

const createAuthorizer = () => ({
    execute: vi.fn(async (): Promise<unknown> => ({ status: 'allowed', principal: PRINCIPAL })),
});

const createApp = async (authorizer: unknown) => {
    const testingModule = await Test.createTestingModule({
        controllers: [ProbeController],
        providers: [{ provide: IAM_DI_TOKENS.MACHINE_OPERATION_AUTHORIZER, useValue: authorizer }],
    }).compile();
    const app = testingModule.createNestApplication(new FastifyAdapter());
    await app.init();

    return app.getHttpAdapter().getInstance();
};
