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
import { Test } from '@nestjs/testing';
import { describe, expect, it, vi } from 'vitest';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { AdminRolesController } from './AdminRolesController';

const BEARER = { authorization: 'Bearer header.payload.signature' };
const PRINCIPAL = Object.freeze({ userId: 'user-1', sessionId: 'session-1', customerId: '1000000001' });
const PAGE = Object.freeze({
    items: [{ id: 'r-1', name: 'customer-iam-admin', allow_count: 3, deny_count: 0 }],
    pagination: { page: 1, page_size: 25, total_items: 1, total_pages: 1 },
});

describe('AdminRolesController', () => {
    it('requires bc-iam:role.read at customer scope from the guard and lists only the principal\'s customer', async () => {
        const authorizer = createAuthorizer();
        const roles = createLister();
        const app = await createApp(authorizer, roles);

        try {
            const response = await get(app, '/admin/roles?page=2&page_size=10', BEARER);

            expect(response.statusCode).toBe(200);
            expect(response.json()).toEqual(PAGE);
            expect(response.headers['cache-control']).toContain('no-store');
            expect(authorizer.execute).toHaveBeenCalledExactlyOnceWith({
                accessToken: 'header.payload.signature',
                permissionId: 'bc-iam:role.read',
                target: { kind: 'customer' },
                requireRecentProof: false,
            });
            expect(roles.execute).toHaveBeenCalledExactlyOnceWith({ customerId: '1000000001', page: 2, page_size: 10 });

            await get(app, '/admin/roles', BEARER);
            expect(roles.execute).toHaveBeenLastCalledWith({ customerId: '1000000001' });
        } finally {
            await app.close();
        }
    });

    it('never lets the request name a customer or a page outside the contract', async () => {
        const roles = createLister();
        const app = await createApp(createAuthorizer(), roles);

        try {
            for (const url of [
                '/admin/roles?customerId=1000000002',
                '/admin/roles?customer_id=1000000002',
                '/admin/roles?page=0',
                '/admin/roles?page=1&page=2',
                '/admin/roles?page_size=9',
                '/admin/roles?page_size=101',
                '/admin/roles?page_size=25.5',
                '/admin/roles?sort=name',
            ]) {
                const response = await get(app, url, BEARER);

                expect(response.statusCode, url).toBe(400);
                expect(response.json()).toEqual({ error: 'invalid-request' });
            }

            expect(roles.execute).not.toHaveBeenCalled();
        } finally {
            await app.close();
        }
    });

    it('answers through the guard, before any read, for unauthenticated, denied and unavailable callers', async () => {
        const authorizer = createAuthorizer();
        const roles = createLister();
        const app = await createApp(authorizer, roles);

        try {
            const anonymous = await get(app, '/admin/roles', {});
            expect(anonymous.statusCode).toBe(401);
            expect(anonymous.headers['www-authenticate']).toBe('Bearer');

            authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'no-role-assignment' });
            const denied = await get(app, '/admin/roles', BEARER);
            expect(denied.statusCode).toBe(403);
            expect(denied.json()).toEqual({ error: 'forbidden' });

            authorizer.execute.mockResolvedValueOnce({ status: 'unauthenticated' });
            expect((await get(app, '/admin/roles', BEARER)).statusCode).toBe(401);

            authorizer.execute.mockRejectedValueOnce(new Error('database detail'));
            expect((await get(app, '/admin/roles', BEARER)).statusCode).toBe(503);

            expect(roles.execute).not.toHaveBeenCalled();
        } finally {
            await app.close();
        }
    });

    it('answers 503 without leaking when the read itself fails, and 503 from the guard without an authorizer', async () => {
        const roles = createLister();
        roles.execute.mockImplementationOnce(() => {
            throw new Error('database detail');
        });
        const app = await createApp(createAuthorizer(), roles);

        try {
            const outage = await get(app, '/admin/roles', BEARER);

            expect(outage.statusCode).toBe(503);
            expect(outage.body).not.toContain('database');
        } finally {
            await app.close();
        }

        const unconfigured = await createApp(null, createLister());

        try {
            expect((await get(unconfigured, '/admin/roles', BEARER)).statusCode).toBe(503);
        } finally {
            await unconfigured.close();
        }
    });
});

const get = (app: Awaited<ReturnType<typeof createApp>>, url: string, headers: Record<string, string>) =>
    app.inject({ method: 'GET', url, headers });

const createAuthorizer = () => ({
    execute: vi.fn(async (): Promise<unknown> => ({ status: 'allowed', principal: PRINCIPAL })),
});

const createLister = () => ({ execute: vi.fn((_command: unknown): unknown => PAGE) });

const createApp = async (authorizer: unknown, roles: unknown) => {
    const testingModule = await Test.createTestingModule({
        controllers: [AdminRolesController],
        providers: [
            { provide: IAM_DI_TOKENS.CUSTOMER_OPERATION_AUTHORIZER, useValue: authorizer },
            { provide: IAM_DI_TOKENS.CUSTOMER_ROLE_LISTER, useValue: roles },
        ],
    }).compile();
    const app = testingModule.createNestApplication(new FastifyAdapter());
    await app.init();

    return app.getHttpAdapter().getInstance();
};
