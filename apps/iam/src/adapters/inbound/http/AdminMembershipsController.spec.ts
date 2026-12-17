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
import { numberedPageSchema } from '../../../contracts/http/CommonHttpContract';
import { CustomerMembershipItemSchema, TenantMembershipItemSchema } from '../../../contracts/http/CustomerAdministrationHttpContract';

const BEARER = { authorization: 'Bearer header.payload.signature' };
const PRINCIPAL = Object.freeze({ userId: 'user-1', sessionId: 'session-1', customerId: '1000000001' });
const PAGE = Object.freeze({
    items: [{ user_id: 'user-a', label: 'Ada', status: 'active', created_at_ms: 10 }],
    pagination: { page: 1, page_size: 25, total_items: 1, total_pages: 1 },
});
const TENANT_PAGE = Object.freeze({
    items: [{ user_id: 'user-a', label: null, created_at_ms: 12 }],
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
            expect(numberedPageSchema(CustomerMembershipItemSchema).safeParse(response.json()).success).toBe(true);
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
            expect(numberedPageSchema(TenantMembershipItemSchema).safeParse(response.json()).success).toBe(true);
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

describe('AdminMembershipsController search', () => {
    it('passes a valid q to both lists, together with paging and the principal\'s customer only', async () => {
        const memberships = createLister();
        const app = await createApp(createAuthorizer(), memberships);

        try {
            expect((await get(app, '/admin/memberships?q=Alice%20Martin&page=2&page_size=10', BEARER)).statusCode).toBe(200);
            expect(memberships.listCustomerMemberships).toHaveBeenLastCalledWith({
                customerId: '1000000001',
                q: 'Alice Martin',
                page: 2,
                page_size: 10,
            });
            expect((await get(app, '/admin/tenants/paris/memberships?q=al', BEARER)).statusCode).toBe(200);
            expect(memberships.listTenantMemberships).toHaveBeenLastCalledWith({
                customerId: '1000000001',
                tenantId: 'paris',
                q: 'al',
            });
        } finally {
            await app.close();
        }
    });

    it('rejects an invalid, repeated or unknown query parameter before any read', async () => {
        const memberships = createLister();
        const app = await createApp(createAuthorizer(), memberships);

        try {
            for (const url of [
                '/admin/memberships?q=',
                '/admin/memberships?q=a',
                `/admin/memberships?q=${'x'.repeat(101)}`,
                '/admin/memberships?q=ab&q=cd',
                '/admin/memberships?q=%20ab',
                '/admin/memberships?q=a%00b',
                '/admin/memberships?search=ab',
                '/admin/memberships?q=ab&customerId=1000000002',
                '/admin/tenants/paris/memberships?q=a',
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
});

describe('AdminMembershipsController label write', () => {
    const put = (app: Awaited<ReturnType<typeof createApp>>, url: string, body: unknown, headers: Record<string, string> = BEARER) =>
        app.inject({
            method: 'PUT',
            url,
            headers: { 'content-type': 'application/json', ...headers },
            payload: typeof body === 'string' ? body : JSON.stringify(body),
        });

    it('requires bc-iam:membership.write at customer scope and writes only in the principal\'s customer, as the principal', async () => {
        const authorizer = createAuthorizer();
        const labels = createLabelSetter();
        const app = await createApp(authorizer, createLister(), labels);

        try {
            expect((await put(app, '/admin/memberships/user-a/label', { label: 'Alice Martin' })).statusCode).toBe(204);
            expect((await put(app, '/admin/memberships/user-a/label', { label: null })).statusCode).toBe(204);
            expect(authorizer.execute).toHaveBeenCalledWith({
                accessToken: 'header.payload.signature',
                permissionId: 'bc-iam:membership.write',
                target: { kind: 'customer' },
                requireRecentProof: false,
            });
            expect(labels.execute).toHaveBeenNthCalledWith(1, {
                customerId: '1000000001',
                userId: 'user-a',
                label: 'Alice Martin',
                auditContext: { origin: 'http', actor: { kind: 'user', id: 'user-1' } },
            });
            expect(labels.execute).toHaveBeenNthCalledWith(2, expect.objectContaining({ label: null }));
        } finally {
            await app.close();
        }
    });

    it('answers one 404 for a non-member and a malformed User id, 204 for an unchanged label', async () => {
        const labels = createLabelSetter();
        labels.execute.mockReturnValueOnce({ status: 'denied', reasonCode: 'membership-not-found', auditPersisted: true });
        labels.execute.mockReturnValueOnce({ status: 'completed', value: 'unchanged' });
        const app = await createApp(createAuthorizer(), createLister(), labels);

        try {
            const missing = await put(app, '/admin/memberships/not-in-customer/label', { label: 'x' });
            expect(missing.statusCode).toBe(404);
            expect(missing.json()).toEqual({ error: 'not-found' });
            expect((await put(app, '/admin/memberships/user-a/label', { label: 'Same' })).statusCode).toBe(204);

            for (const id of ['%20', 'a%2Fb', '-leading', 'semi%3Bcolon']) {
                const malformed = await put(app, `/admin/memberships/${id}/label`, { label: 'x' });

                expect(malformed.statusCode, id).toBe(404);
                expect(malformed.json()).toEqual({ error: 'not-found' });
            }

            expect(labels.execute).toHaveBeenCalledTimes(2);
        } finally {
            await app.close();
        }
    });

    it('rejects any body other than exactly a valid {label} and any non-JSON media type before writing', async () => {
        const labels = createLabelSetter();
        const app = await createApp(createAuthorizer(), createLister(), labels);

        try {
            for (const body of [
                {},
                { label: 5 },
                { label: undefined },
                { label: '' },
                { label: ' padded' },
                { label: 'bad\u0000' },
                { label: 'x'.repeat(101) },
                { label: 'ok', customerId: '1000000002' },
                { label: 'ok', extra: true },
                ['ok'],
                'null',
                '{"label": ',
            ]) {
                const response = await put(app, '/admin/memberships/user-a/label', body);

                expect(response.statusCode, JSON.stringify(body)).toBe(400);
            }

            const text = await app.inject({
                method: 'PUT',
                url: '/admin/memberships/user-a/label',
                headers: { ...BEARER, 'content-type': 'text/plain' },
                payload: '{"label":"x"}',
            });

            expect(text.statusCode).toBe(415);
            expect(labels.execute).not.toHaveBeenCalled();
        } finally {
            await app.close();
        }
    });

    it('is refused by the guard before any write, and fails closed when the write fails', async () => {
        const authorizer = createAuthorizer();
        const labels = createLabelSetter();
        const app = await createApp(authorizer, createLister(), labels);

        try {
            expect((await put(app, '/admin/memberships/user-a/label', { label: 'x' }, {})).statusCode).toBe(401);
            authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'permission-not-in-role' });
            expect((await put(app, '/admin/memberships/user-a/label', { label: 'x' })).statusCode).toBe(403);
            expect(labels.execute).not.toHaveBeenCalled();

            labels.execute.mockImplementationOnce(() => {
                throw new Error('database detail');
            });
            const outage = await put(app, '/admin/memberships/user-a/label', { label: 'x' });

            expect(outage.statusCode).toBe(503);
            expect(outage.body).not.toContain('database');
        } finally {
            await app.close();
        }
    });
});

describe('AdminMembershipsController status write', () => {
    const put = (app: Awaited<ReturnType<typeof createApp>>, url: string, body: unknown, headers: Record<string, string> = BEARER) =>
        app.inject({
            method: 'PUT',
            url,
            headers: { 'content-type': 'application/json', ...headers },
            payload: typeof body === 'string' ? body : JSON.stringify(body),
        });
    const withApp = (statuses: ReturnType<typeof createStatusSetter>, authorizer = createAuthorizer()) =>
        createApp(authorizer, createLister(), createLabelSetter(), statuses);

    it('requires bc-iam:membership.write with recent proof and changes only the principal\'s customer, as the principal', async () => {
        const authorizer = createAuthorizer();
        const statuses = createStatusSetter();
        const app = await withApp(statuses, authorizer);

        try {
            expect((await put(app, '/admin/memberships/user-a/status', { status: 'suspended' })).statusCode).toBe(204);
            expect((await put(app, '/admin/memberships/user-a/status', { status: 'active' })).statusCode).toBe(204);
            expect(authorizer.execute).toHaveBeenCalledWith({
                accessToken: 'header.payload.signature',
                permissionId: 'bc-iam:membership.write',
                target: { kind: 'customer' },
                requireRecentProof: true,
            });
            expect(statuses.execute).toHaveBeenNthCalledWith(1, {
                customerId: '1000000001',
                userId: 'user-a',
                status: 'suspended',
                auditContext: { origin: 'http', actor: { kind: 'user', id: 'user-1' } },
            });
            expect(statuses.execute).toHaveBeenNthCalledWith(2, expect.objectContaining({ status: 'active' }));
        } finally {
            await app.close();
        }
    });

    it('rejects anything but exactly {status: active|suspended}, and a non-JSON request, before any change', async () => {
        const statuses = createStatusSetter();
        const app = await withApp(statuses);

        try {
            for (const body of [{}, { status: 'deleted' }, { status: 'Suspended' }, { status: null }, { status: 'active', extra: 1 }, { state: 'active' }, [], 'null']) {
                const response = await put(app, '/admin/memberships/user-a/status', body);

                expect(response.statusCode, JSON.stringify(body)).toBe(400);
                expect(response.json()).toEqual({ error: 'invalid-request' });
            }

            expect((await put(app, '/admin/memberships/user-a/status', '{')).statusCode).toBe(400); // framework's own parse error

            const text = await app.inject({
                method: 'PUT',
                url: '/admin/memberships/user-a/status',
                headers: { ...BEARER, 'content-type': 'text/plain' },
                payload: 'suspended',
            });
            expect(text.statusCode).toBe(415);
            expect(statuses.execute).not.toHaveBeenCalled();
        } finally {
            await app.close();
        }
    });

    it('answers 409 for the last administrator and one 404 for a non-member or malformed User id', async () => {
        const statuses = createStatusSetter();
        const app = await withApp(statuses);

        try {
            statuses.execute.mockReturnValueOnce({ status: 'denied', reasonCode: 'last-administrator', auditPersisted: true });
            const last = await put(app, '/admin/memberships/user-a/status', { status: 'suspended' });
            expect(last.statusCode).toBe(409);
            expect(last.json()).toEqual({ error: 'last-administrator' });

            statuses.execute.mockReturnValueOnce({ status: 'denied', reasonCode: 'membership-not-found', auditPersisted: true });
            const missing = await put(app, '/admin/memberships/nobody/status', { status: 'suspended' });
            expect(missing.statusCode).toBe(404);
            expect(missing.json()).toEqual({ error: 'not-found' });

            statuses.execute.mockClear();

            for (const id of ['%20', 'a%2Fb', '-leading', 'semi%3Bcolon']) {
                expect((await put(app, `/admin/memberships/${id}/status`, { status: 'suspended' })).statusCode, id).toBe(404);
            }

            expect(statuses.execute).not.toHaveBeenCalled();
        } finally {
            await app.close();
        }
    });

    it('is refused by the guard before any change, asks for step-up when the proof is stale, and fails closed', async () => {
        const authorizer = createAuthorizer();
        const statuses = createStatusSetter();
        const app = await withApp(statuses, authorizer);

        try {
            expect((await put(app, '/admin/memberships/user-a/status', { status: 'suspended' }, { 'content-type': 'application/json' })).statusCode).toBe(401);

            authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'no-role-assignment' });
            expect((await put(app, '/admin/memberships/user-a/status', { status: 'suspended' })).statusCode).toBe(403);

            authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'recent-proof-required' });
            const stale = await put(app, '/admin/memberships/user-a/status', { status: 'suspended' });
            expect(stale.statusCode).toBe(403);
            expect(stale.json()).toEqual({ error: 'recent-proof-required' });

            expect(statuses.execute).not.toHaveBeenCalled();

            statuses.execute.mockImplementationOnce(() => {
                throw new Error('database detail');
            });
            const outage = await put(app, '/admin/memberships/user-a/status', { status: 'suspended' });
            expect(outage.statusCode).toBe(503);
            expect(outage.body).not.toContain('database');
        } finally {
            await app.close();
        }
    });
});

const createLabelSetter = () => ({
    execute: vi.fn((_command: unknown): unknown => ({ status: 'completed', value: 'changed' })),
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

const createStatusSetter = () => ({
    execute: vi.fn((_command: unknown): unknown => ({ status: 'completed', value: 'changed' })),
});

const createApp = async (
    authorizer: unknown,
    memberships: unknown,
    labels: unknown = createLabelSetter(),
    statuses: unknown = createStatusSetter()
) => {
    const testingModule = await Test.createTestingModule({
        controllers: [AdminMembershipsController],
        providers: [
            { provide: IAM_DI_TOKENS.CUSTOMER_OPERATION_AUTHORIZER, useValue: authorizer },
            { provide: IAM_DI_TOKENS.CUSTOMER_MEMBERSHIP_LISTER, useValue: memberships },
            { provide: IAM_DI_TOKENS.MEMBERSHIP_LABEL_SETTER, useValue: labels },
            { provide: IAM_DI_TOKENS.MEMBERSHIP_STATUS_SETTER, useValue: statuses },
        ],
    }).compile();
    const app = testingModule.createNestApplication(new FastifyAdapter());
    await app.init();

    return app.getHttpAdapter().getInstance();
};
