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
import { numberedPageSchema } from '../../../contracts/http/CommonHttpContract';
import {
    CustomerRoleDetailSchema,
    CustomerRoleItemSchema,
    RoleAssignmentItemSchema,
    RolePermissionItemSchema,
} from '../../../contracts/http/OperatorReadHttpContract';

const BEARER = { authorization: 'Bearer header.payload.signature' };
const PRINCIPAL = Object.freeze({ userId: 'user-1', sessionId: 'session-1', customerId: '1000000001' });
const ROLE_ID = '018f47a2-7b3c-7def-8abc-00000000a001';
const PAGE = Object.freeze({
    items: [{ id: ROLE_ID, name: 'customer-iam-admin', allow_count: 3, deny_count: 0 }],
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
            expect(numberedPageSchema(CustomerRoleItemSchema).safeParse(response.json()).success).toBe(true);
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

describe('AdminRolesController assignments', () => {
    it('requires bc-iam:assignment.read at customer scope and reads only the principal\'s customer', async () => {
        const authorizer = createAuthorizer();
        const assignments = createAssignmentLister();
        const app = await createApp(authorizer, createLister(), assignments);

        try {
            const response = await get(app, '/admin/roles/r-1/assignments?page=2&page_size=10', BEARER);

            expect(response.statusCode).toBe(200);
            expect(response.json()).toEqual(ASSIGNMENTS);
            expect(numberedPageSchema(RoleAssignmentItemSchema).safeParse(response.json()).success).toBe(true);
            expect(authorizer.execute).toHaveBeenCalledExactlyOnceWith({
                accessToken: 'header.payload.signature',
                permissionId: 'bc-iam:assignment.read',
                target: { kind: 'customer' },
                requireRecentProof: false,
            });
            expect(assignments.execute).toHaveBeenCalledExactlyOnceWith({
                customerId: '1000000001',
                roleId: 'r-1',
                page: 2,
                page_size: 10,
            });
        } finally {
            await app.close();
        }
    });

    it('answers one 404 for a missing role and a malformed id, and validates the page before reading', async () => {
        const assignments = createAssignmentLister();
        assignments.execute.mockReturnValueOnce(undefined);
        const app = await createApp(createAuthorizer(), createLister(), assignments);

        try {
            const missing = await get(app, '/admin/roles/other-customers-role/assignments', BEARER);
            expect(missing.statusCode).toBe(404);
            expect(missing.json()).toEqual({ error: 'not-found' });

            for (const id of ['%20', 'a%2Fb', '-leading', 'semi%3Bcolon']) {
                const malformed = await get(app, `/admin/roles/${id}/assignments`, BEARER);

                expect(malformed.statusCode, id).toBe(404);
                expect(malformed.json()).toEqual({ error: 'not-found' });
            }

            // Fastify refuses an oversized route parameter itself, before the guard or any service.
            expect((await get(app, `/admin/roles/${'x'.repeat(129)}/assignments`, BEARER)).statusCode).toBe(414);
            expect((await get(app, '/admin/roles/r-1/assignments?page_size=9', BEARER)).statusCode).toBe(400);
            expect((await get(app, '/admin/roles/r-1/assignments?customerId=1000000002', BEARER)).statusCode).toBe(400);
            expect(assignments.execute).toHaveBeenCalledTimes(1);
        } finally {
            await app.close();
        }
    });

    it('is refused by the guard before any read, and fails closed when the read fails', async () => {
        const authorizer = createAuthorizer();
        const assignments = createAssignmentLister();
        const app = await createApp(authorizer, createLister(), assignments);

        try {
            expect((await get(app, '/admin/roles/r-1/assignments', {})).statusCode).toBe(401);
            authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'permission-not-in-role' });
            expect((await get(app, '/admin/roles/r-1/assignments', BEARER)).statusCode).toBe(403);
            expect(assignments.execute).not.toHaveBeenCalled();

            assignments.execute.mockImplementationOnce(() => {
                throw new Error('database detail');
            });
            const outage = await get(app, '/admin/roles/r-1/assignments', BEARER);

            expect(outage.statusCode).toBe(503);
            expect(outage.body).not.toContain('database');
        } finally {
            await app.close();
        }
    });
});

describe('AdminRolesController detail', () => {
    it('requires bc-iam:role.read at customer scope and reads only the principal\'s customer', async () => {
        const authorizer = createAuthorizer();
        const reader = createReader();
        const app = await createApp(authorizer, createLister(), createAssignmentLister(), reader);

        try {
            const detail = await get(app, '/admin/roles/r-1', BEARER);

            expect(detail.statusCode).toBe(200);
            expect(detail.json()).toEqual(DETAIL);
            expect(CustomerRoleDetailSchema.safeParse(detail.json()).success).toBe(true);
            expect(detail.headers['cache-control']).toContain('no-store');
            expect(reader.getRole).toHaveBeenCalledExactlyOnceWith({ customerId: '1000000001', roleId: 'r-1' });

            const rules = await get(app, '/admin/roles/r-1/permissions?page=2&page_size=10', BEARER);

            expect(rules.statusCode).toBe(200);
            expect(rules.json()).toEqual(RULES);
            expect(numberedPageSchema(RolePermissionItemSchema).safeParse(rules.json()).success).toBe(true);
            expect(reader.listRolePermissions).toHaveBeenCalledExactlyOnceWith({
                customerId: '1000000001',
                roleId: 'r-1',
                page: 2,
                page_size: 10,
            });
            expect(authorizer.execute).toHaveBeenCalledTimes(2);
            expect(authorizer.execute).toHaveBeenLastCalledWith({
                accessToken: 'header.payload.signature',
                permissionId: 'bc-iam:role.read',
                target: { kind: 'customer' },
                requireRecentProof: false,
            });
        } finally {
            await app.close();
        }
    });

    it('answers one 404 for a missing role and a malformed id, and validates the page before reading', async () => {
        const reader = createReader();
        reader.getRole.mockReturnValueOnce(undefined);
        reader.listRolePermissions.mockReturnValueOnce(undefined);
        const app = await createApp(createAuthorizer(), createLister(), createAssignmentLister(), reader);

        try {
            for (const url of ['/admin/roles/other-customers-role', '/admin/roles/other-customers-role/permissions']) {
                const missing = await get(app, url, BEARER);

                expect(missing.statusCode, url).toBe(404);
                expect(missing.json()).toEqual({ error: 'not-found' });
            }

            for (const id of ['%20', 'a%2Fb', '-leading', 'semi%3Bcolon']) {
                for (const suffix of ['', '/permissions']) {
                    const malformed = await get(app, `/admin/roles/${id}${suffix}`, BEARER);

                    expect(malformed.statusCode, id + suffix).toBe(404);
                    expect(malformed.json()).toEqual({ error: 'not-found' });
                }
            }

            for (const query of ['page_size=9', 'page=0', 'customerId=1000000002', 'sort=permission_id']) {
                expect((await get(app, `/admin/roles/r-1/permissions?${query}`, BEARER)).statusCode, query).toBe(400);
            }

            expect(reader.getRole).toHaveBeenCalledTimes(1);
            expect(reader.listRolePermissions).toHaveBeenCalledTimes(1);
        } finally {
            await app.close();
        }
    });

    it('is refused by the guard before any read, and fails closed when the read fails', async () => {
        const authorizer = createAuthorizer();
        const reader = createReader();
        const app = await createApp(authorizer, createLister(), createAssignmentLister(), reader);

        try {
            for (const url of ['/admin/roles/r-1', '/admin/roles/r-1/permissions']) {
                expect((await get(app, url, {})).statusCode, url).toBe(401);
                authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'permission-not-in-role' });
                expect((await get(app, url, BEARER)).statusCode, url).toBe(403);
            }

            expect(reader.getRole).not.toHaveBeenCalled();
            expect(reader.listRolePermissions).not.toHaveBeenCalled();

            reader.getRole.mockImplementationOnce(() => {
                throw new Error('database detail');
            });
            reader.listRolePermissions.mockImplementationOnce(() => {
                throw new Error('database detail');
            });

            for (const url of ['/admin/roles/r-1', '/admin/roles/r-1/permissions']) {
                const outage = await get(app, url, BEARER);

                expect(outage.statusCode, url).toBe(503);
                expect(outage.body).not.toContain('database');
            }
        } finally {
            await app.close();
        }
    });
});

describe('AdminRolesController assignment removal', () => {
    const remove = (app: Awaited<ReturnType<typeof createApp>>, url: string, headers: Record<string, string> = BEARER) =>
        app.inject({ method: 'DELETE', url, headers });

    it('requires bc-iam:assignment.write with recent proof and removes only as the principal, in their customer', async () => {
        const authorizer = createAuthorizer();
        const remover = createRemover();
        const app = await createApp(authorizer, createLister(), createAssignmentLister(), createReader(), remover);

        try {
            const response = await remove(app, '/admin/roles/r-1/assignments/users/u-2');

            expect(response.statusCode).toBe(204);
            expect(response.body).toBe('');
            expect(response.headers['cache-control']).toContain('no-store');
            expect(authorizer.execute).toHaveBeenCalledExactlyOnceWith({
                accessToken: 'header.payload.signature',
                permissionId: 'bc-iam:assignment.write',
                target: { kind: 'customer' },
                requireRecentProof: true,
            });
            // The customer and the actor come from the guard's principal; the request names neither.
            expect(remover.execute).toHaveBeenCalledExactlyOnceWith({
                customerId: '1000000001',
                roleId: 'r-1',
                userId: 'u-2',
                auditContext: { origin: 'http', actor: { kind: 'user', id: 'user-1' } },
            });
        } finally {
            await app.close();
        }
    });

    it('answers 409 for the last administrator and one 404 for every other refusal or malformed id', async () => {
        const remover = createRemover();
        const app = await createApp(createAuthorizer(), createLister(), createAssignmentLister(), createReader(), remover);

        try {
            remover.execute.mockReturnValueOnce({ status: 'denied', reasonCode: 'last-administrator', auditPersisted: true });
            const last = await remove(app, '/admin/roles/r-1/assignments/users/u-2');
            expect(last.statusCode).toBe(409);
            expect(last.json()).toEqual({ error: 'last-administrator' });

            for (const reasonCode of ['role-not-found', 'assignment-not-found', 'invalid-command']) {
                remover.execute.mockReturnValueOnce({ status: 'denied', reasonCode, auditPersisted: true });
                const refused = await remove(app, '/admin/roles/r-1/assignments/users/u-2');
                expect(refused.statusCode, reasonCode).toBe(404);
                expect(refused.json()).toEqual({ error: 'not-found' });
            }

            remover.execute.mockClear();

            for (const url of ['/admin/roles/-bad/assignments/users/u-2', '/admin/roles/r-1/assignments/users/_bad']) {
                expect((await remove(app, url)).statusCode, url).toBe(404);
            }

            expect(remover.execute).not.toHaveBeenCalled();
        } finally {
            await app.close();
        }
    });

    it('is refused by the guard before any write, asks for step-up when the proof is stale, and fails closed', async () => {
        const authorizer = createAuthorizer();
        const remover = createRemover();
        const app = await createApp(authorizer, createLister(), createAssignmentLister(), createReader(), remover);

        try {
            expect((await remove(app, '/admin/roles/r-1/assignments/users/u-2', {})).statusCode).toBe(401);

            authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'no-role-assignment' });
            expect((await remove(app, '/admin/roles/r-1/assignments/users/u-2')).statusCode).toBe(403);

            authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'recent-proof-required' });
            const stale = await remove(app, '/admin/roles/r-1/assignments/users/u-2');
            expect(stale.statusCode).toBe(403);
            expect(stale.json()).toEqual({ error: 'recent-proof-required' });

            expect(remover.execute).not.toHaveBeenCalled();

            remover.execute.mockImplementationOnce(() => {
                throw new Error('database detail');
            });
            const outage = await remove(app, '/admin/roles/r-1/assignments/users/u-2');
            expect(outage.statusCode).toBe(503);
            expect(outage.body).not.toContain('database');
        } finally {
            await app.close();
        }
    });
});

describe('AdminRolesController assignment', () => {
    const assign = (app: Awaited<ReturnType<typeof createApp>>, url: string, headers: Record<string, string> = BEARER) =>
        app.inject({ method: 'PUT', url, headers });
    const withApp = async (assigner: ReturnType<typeof createAssigner>, authorizer = createAuthorizer()) =>
        createApp(authorizer, createLister(), createAssignmentLister(), createReader(), createRemover(), assigner);

    it('requires bc-iam:assignment.write with recent proof and assigns only as the principal, in their customer', async () => {
        const authorizer = createAuthorizer();
        const assigner = createAssigner();
        const app = await withApp(assigner, authorizer);

        try {
            const response = await assign(app, '/admin/roles/r-1/assignments/users/u-2');

            expect(response.statusCode).toBe(204);
            expect(response.body).toBe('');
            expect(response.headers['cache-control']).toContain('no-store');
            expect(authorizer.execute).toHaveBeenCalledExactlyOnceWith({
                accessToken: 'header.payload.signature',
                permissionId: 'bc-iam:assignment.write',
                target: { kind: 'customer' },
                requireRecentProof: true,
            });
            expect(assigner.execute).toHaveBeenCalledExactlyOnceWith({
                customerId: '1000000001',
                roleId: 'r-1',
                userId: 'u-2',
                auditContext: { origin: 'http', actor: { kind: 'user', id: 'user-1' } },
            });

            // Already held is the same success.
            assigner.execute.mockReturnValueOnce({ status: 'completed', value: { roleId: 'r-1', userId: 'u-2', outcome: 'unchanged' } });
            expect((await assign(app, '/admin/roles/r-1/assignments/users/u-2')).statusCode).toBe(204);
        } finally {
            await app.close();
        }
    });

    it('answers one 404 for a missing role or User, and 409 with the reason for a member who cannot receive the role', async () => {
        const assigner = createAssigner();
        const app = await withApp(assigner);

        try {
            for (const reasonCode of ['role-not-found', 'principal-not-found', 'invalid-command']) {
                assigner.execute.mockReturnValueOnce({ status: 'denied', reasonCode, auditPersisted: true });
                const refused = await assign(app, '/admin/roles/r-1/assignments/users/u-2');
                expect(refused.statusCode, reasonCode).toBe(404);
                expect(refused.json()).toEqual({ error: 'not-found' });
            }

            for (const reasonCode of ['principal-unavailable', 'scope-unavailable']) {
                assigner.execute.mockReturnValueOnce({ status: 'denied', reasonCode, auditPersisted: true });
                const refused = await assign(app, '/admin/roles/r-1/assignments/users/u-2');
                expect(refused.statusCode, reasonCode).toBe(409);
                expect(refused.json()).toEqual({ error: reasonCode });
            }

            assigner.execute.mockClear();

            for (const url of ['/admin/roles/-bad/assignments/users/u-2', '/admin/roles/r-1/assignments/users/_bad']) {
                expect((await assign(app, url)).statusCode, url).toBe(404);
            }

            expect(assigner.execute).not.toHaveBeenCalled();
        } finally {
            await app.close();
        }
    });

    it('is refused by the guard before any write, asks for step-up when the proof is stale, and fails closed', async () => {
        const authorizer = createAuthorizer();
        const assigner = createAssigner();
        const app = await withApp(assigner, authorizer);

        try {
            expect((await assign(app, '/admin/roles/r-1/assignments/users/u-2', {})).statusCode).toBe(401);

            authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'no-role-assignment' });
            expect((await assign(app, '/admin/roles/r-1/assignments/users/u-2')).statusCode).toBe(403);

            authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'recent-proof-required' });
            const stale = await assign(app, '/admin/roles/r-1/assignments/users/u-2');
            expect(stale.statusCode).toBe(403);
            expect(stale.json()).toEqual({ error: 'recent-proof-required' });

            expect(assigner.execute).not.toHaveBeenCalled();

            assigner.execute.mockImplementationOnce(() => {
                throw new Error('database detail');
            });
            const outage = await assign(app, '/admin/roles/r-1/assignments/users/u-2');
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

const ASSIGNMENTS = Object.freeze({
    items: [{ principal_kind: 'user', principal_id: 'user-a', label: null, created_at_ms: 20 }],
    pagination: { page: 1, page_size: 25, total_items: 1, total_pages: 1 },
});
const DETAIL = Object.freeze({
    id: ROLE_ID,
    name: 'customer-iam-admin',
    scope: { kind: 'customer' },
    allow_count: 3,
    deny_count: 0,
    created_at_ms: 1,
    updated_at_ms: 2,
});
const RULES = Object.freeze({
    items: [{ permission_id: 'bc-iam:role.read', effect: 'allow' }],
    pagination: { page: 2, page_size: 10, total_items: 11, total_pages: 2 },
});
const createReader = () => ({
    getRole: vi.fn((_command: unknown): unknown => DETAIL),
    listRolePermissions: vi.fn((_command: unknown): unknown => RULES),
});
const createAssigner = () => ({
    execute: vi.fn((_command: unknown): unknown => ({ status: 'completed', value: { roleId: 'r-1', userId: 'u-2', outcome: 'assigned' } })),
});
const createRemover = () => ({
    execute: vi.fn((_command: unknown): unknown => ({ status: 'completed', value: { roleId: 'r-1', userId: 'u-2' } })),
});
const createAssignmentLister = () => ({ execute: vi.fn((_command: unknown): unknown => ASSIGNMENTS) });

const createLister = () => ({ execute: vi.fn((_command: unknown): unknown => PAGE) });

const createApp = async (
    authorizer: unknown,
    roles: unknown,
    assignments: unknown = createAssignmentLister(),
    reader: unknown = createReader(),
    remover: unknown = createRemover(),
    assigner: unknown = createAssigner()
) => {
    const testingModule = await Test.createTestingModule({
        controllers: [AdminRolesController],
        providers: [
            { provide: IAM_DI_TOKENS.CUSTOMER_OPERATION_AUTHORIZER, useValue: authorizer },
            { provide: IAM_DI_TOKENS.CUSTOMER_ROLE_LISTER, useValue: roles },
            { provide: IAM_DI_TOKENS.ROLE_ASSIGNMENT_LISTER, useValue: assignments },
            { provide: IAM_DI_TOKENS.CUSTOMER_ROLE_READER, useValue: reader },
            { provide: IAM_DI_TOKENS.USER_ROLE_ASSIGNMENT_REMOVER, useValue: remover },
            { provide: IAM_DI_TOKENS.USER_ROLE_ASSIGNER, useValue: assigner },
        ],
    }).compile();
    const app = testingModule.createNestApplication(new FastifyAdapter());
    await app.init();

    return app.getHttpAdapter().getInstance();
};
