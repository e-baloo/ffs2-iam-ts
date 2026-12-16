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
    AuthorizedCustomer,
    CustomerOperationGuard,
    RequireCustomerOperation,
    type AuthorizedCustomerPrincipal,
} from './CustomerOperationGuard';

const ACCESS_TOKEN = 'header.payload.signature';
const BEARER = { authorization: `Bearer ${ACCESS_TOKEN}` };
const PRINCIPAL = Object.freeze({ userId: 'user-1', sessionId: 'session-1', customerId: '1000000001' });

@Controller('probe')
@UseGuards(CustomerOperationGuard)
class ProbeController {
    @Get('customer')
    @RequireCustomerOperation({ permissionId: 'bc-demo:thing.read', target: { kind: 'customer' } })
    customer(@AuthorizedCustomer() principal: AuthorizedCustomerPrincipal | undefined) {
        return { principal };
    }

    @Get('tenants/:tenantId')
    @RequireCustomerOperation({
        permissionId: 'bc-demo:thing.write',
        target: { kind: 'tenant', param: 'tenantId' },
        requireRecentProof: true,
    })
    tenant() {
        return { ok: true };
    }

    @Get('undeclared')
    undeclared() {
        return { reached: true };
    }
}

describe('CustomerOperationGuard', () => {
    it('lets an allowed request through and hands the handler only identifiers', async () => {
        const authorizer = createAuthorizer();
        const app = await createApp(authorizer);

        try {
            const response = await get(app, '/probe/customer', BEARER);

            expect(response.statusCode).toBe(200);
            expect(response.json()).toEqual({ principal: PRINCIPAL });
            expect(response.headers['cache-control']).toContain('no-store');
            expect(JSON.stringify(response.json())).not.toContain(ACCESS_TOKEN);
            expect(authorizer.execute).toHaveBeenCalledExactlyOnceWith({
                accessToken: ACCESS_TOKEN,
                permissionId: 'bc-demo:thing.read',
                target: { kind: 'customer' },
                requireRecentProof: false,
            });
        } finally {
            await app.close();
        }
    });

    it('resolves a tenant target from the declared route parameter and forwards the recent-proof requirement', async () => {
        const authorizer = createAuthorizer();
        const app = await createApp(authorizer);

        try {
            expect((await get(app, '/probe/tenants/tenant-7', BEARER)).statusCode).toBe(200);
            expect(authorizer.execute).toHaveBeenCalledExactlyOnceWith({
                accessToken: ACCESS_TOKEN,
                permissionId: 'bc-demo:thing.write',
                target: { kind: 'tenant', tenantId: 'tenant-7' },
                requireRecentProof: true,
            });
            expect((await get(app, `/probe/tenants/${'x'.repeat(65)}`, BEARER)).statusCode).toBe(400);
            expect(authorizer.execute).toHaveBeenCalledOnce();
        } finally {
            await app.close();
        }
    });

    it('answers 401 with a Bearer challenge for a missing, malformed or unverified token, never reaching the decision for the first two', async () => {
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

    it('answers a generic 403 for every denial except the step-up signal, and 400 for an invalid request', async () => {
        const authorizer = createAuthorizer();
        const app = await createApp(authorizer);

        try {
            for (const reason of ['permission-unknown', 'permission-not-approved', 'membership-unavailable', 'no-allow']) {
                authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason });
                const response = await get(app, '/probe/customer', BEARER);

                expect(response.statusCode).toBe(403);
                expect(response.json()).toEqual({ error: 'forbidden' });
                expect(response.body).not.toContain(reason);
            }

            authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'recent-proof-required' });
            const stepUp = await get(app, '/probe/customer', BEARER);

            expect(stepUp.statusCode).toBe(403);
            expect(stepUp.json()).toEqual({ error: 'recent-proof-required' });

            authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'invalid-request' });
            expect((await get(app, '/probe/customer', BEARER)).statusCode).toBe(400);
        } finally {
            await app.close();
        }
    });

    it('fails closed with 503 when the authorizer is absent or throws, and never reaches a handler without a declaration', async () => {
        const unconfigured = await createApp(null);

        try {
            const response = await get(unconfigured, '/probe/customer', BEARER);

            expect(response.statusCode).toBe(503);
            expect(response.json()).toEqual({ error: 'unavailable' });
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

            const undeclared = await get(app, '/probe/undeclared', BEARER);

            expect(undeclared.statusCode).toBe(403);
            expect(undeclared.body).not.toContain('reached');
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
        providers: [{ provide: IAM_DI_TOKENS.CUSTOMER_OPERATION_AUTHORIZER, useValue: authorizer }],
    }).compile();
    const app = testingModule.createNestApplication(new FastifyAdapter());
    await app.init();

    return app.getHttpAdapter().getInstance();
};
