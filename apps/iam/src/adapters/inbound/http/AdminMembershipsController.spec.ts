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
import { AdminMembershipsController } from './AdminMembershipsController';

const BEARER = { authorization: 'Bearer header.payload.signature' };
const PRINCIPAL = Object.freeze({ userId: 'user-1', sessionId: 'session-1', customerId: '1000000001' });
const PAGE = Object.freeze({
    items: [{ user_id: 'user-a', status: 'active', created_at_ms: 10 }],
    pagination: { page: 1, page_size: 25, total_items: 1, total_pages: 1 },
});
const TENANT_PAGE = Object.freeze({
    items: [{ user_id: 'user-a', created_at_ms: 12 }],
    pagination: { page: 1, page_size: 25, total_items: 1, total_pages: 1 },
});

describe('AdminMembershipsController', () => {
    it('requires bc-iam:membership.read at customer scope and lists only the principal\'s customer', async () => {
        const authorizer = createAuthorizer();
        const memberships = createLister();
        const app = await createApp(authorizer, memberships);

        try {
            const response = await get(app, '/admin/memberships?page=2&page_size=10', BEARER);

            expect(response.statusCode).toBe(200);
            expect(response.json()).toEqual(PAGE);
            expect(response.headers['cache-control']).toContain('no-store');
            expect(authorizer.execute).toHaveBeenCalledExactlyOnceWith({
                accessToken: 'header.payload.signature',
                permissionId: 'bc-iam:membership.read',
                target: { kind: 'customer' },
                requireRecentProof: false,
            });
            expect(memberships.listCustomerMemberships).toHaveBeenCalledExactlyOnceWith({
                customerId: '1000000001',
                page: 2,
                page_size: 10,
            });
        } finally {
            await app.close();
        }
    });

    it('reads a tenant inside the caller\'s customer, with the same permission and customer-scope decision', async () => {
        const authorizer = createAuthorizer();
        const memberships = createLister();
        const app = await createApp(authorizer, memberships);

        try {
            const response = await get(app, '/admin/tenants/paris/memberships', BEARER);

            expect(response.statusCode).toBe(200);
            expect(response.json()).toEqual(TENANT_PAGE);
            // The tenant never changes the decision target: authorization stays at customer scope.
            expect(authorizer.execute).toHaveBeenCalledWith(
                expect.objectContaining({ permissionId: 'bc-iam:membership.read', target: { kind: 'customer' } })
            );
            expect(memberships.listTenantMemberships).toHaveBeenCalledExactlyOnceWith({
                customerId: '1000000001',
                tenantId: 'paris',
            });

            memberships.listTenantMemberships.mockReturnValueOnce(undefined);
            const missing = await get(app, '/admin/tenants/nowhere/memberships', BEARER);

            expect(missing.statusCode).toBe(404);
            expect(missing.json()).toEqual({ error: 'not-found' });
        } finally {
            await app.close();
        }
    });

    it('never lets the request name a customer or a page outside the contract', async () => {
        const memberships = createLister();
        const app = await createApp(createAuthorizer(), memberships);

        try {
            for (const url of [
                '/admin/memberships?customerId=1000000002',
                '/admin/memberships?page=0',
                '/admin/memberships?page_size=9',
                '/admin/memberships?page_size=101',
                '/admin/memberships?sort=user',
                '/admin/tenants/paris/memberships?customerId=1000000002',
                '/admin/tenants/paris/memberships?page_size=5',
            ]) {
                const response = await get(app, url, BEARER);

                expect(response.statusCode, url).toBe(400);
                expect(response.json()).toEqual({ error: 'invalid-request' });
            }

            expect(memberships.listCustomerMemberships).not.toHaveBeenCalled();
            expect(memberships.listTenantMemberships).not.toHaveBeenCalled();
        } finally {
            await app.close();
        }
    });

    it('is refused by the guard before any read, and fails closed when the read fails', async () => {
        const authorizer = createAuthorizer();
        const memberships = createLister();
        const app = await createApp(authorizer, memberships);

        try {
            for (const url of ['/admin/memberships', '/admin/tenants/paris/memberships']) {
                const anonymous = await get(app, url, {});

                expect(anonymous.statusCode).toBe(401);
                expect(anonymous.headers['www-authenticate']).toBe('Bearer');

                authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'permission-not-in-role' });
                expect((await get(app, url, BEARER)).statusCode).toBe(403);
            }

            expect(memberships.listCustomerMemberships).not.toHaveBeenCalled();
            expect(memberships.listTenantMemberships).not.toHaveBeenCalled();

            memberships.listCustomerMemberships.mockImplementationOnce(() => {
                throw new Error('database detail');
            });
            const outage = await get(app, '/admin/memberships', BEARER);

            expect(outage.statusCode).toBe(503);
            expect(outage.body).not.toContain('database');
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

const createLister = () => ({
    listCustomerMemberships: vi.fn((_command: unknown): unknown => PAGE),
    listTenantMemberships: vi.fn((_command: unknown): unknown => TENANT_PAGE),
});

const createApp = async (authorizer: unknown, memberships: unknown) => {
    const testingModule = await Test.createTestingModule({
        controllers: [AdminMembershipsController],
        providers: [
            { provide: IAM_DI_TOKENS.CUSTOMER_OPERATION_AUTHORIZER, useValue: authorizer },
            { provide: IAM_DI_TOKENS.CUSTOMER_MEMBERSHIP_LISTER, useValue: memberships },
        ],
    }).compile();
    const app = testingModule.createNestApplication(new FastifyAdapter());
    await app.init();

    return app.getHttpAdapter().getInstance();
};
