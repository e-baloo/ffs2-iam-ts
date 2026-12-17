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
import { OperatorRoleController } from './OperatorRoleController';

const BEARER = { authorization: 'Bearer header.payload.signature' };
const JSON_HEADERS = { ...BEARER, 'content-type': 'application/json' };
const OPERATOR = Object.freeze({
    userId: 'operator-1',
    sessionId: 'session-1',
    customerId: '1000000009',
});
const ROLE_ID = '018f47a2-7b3c-7def-8abc-00000000a001';
const SERVICE_PRINCIPAL_ID = '018f47a2-7b3c-7def-8abc-00000000a002';
const PERMISSION_ID = 'crm:contact.read';

describe('OperatorRoleController (ADR-073)', () => {
    describe('role creation and deletion', () => {
        it('creates customer- and tenant-owned roles from the path, with the http origin', async () => {
            const f = await fixture();

            try {
                const customer = await f.post('/operator/customers/1000000001/roles', {
                    name: 'Support',
                });

                expect(customer.statusCode).toBe(201);
                expect(customer.json()).toEqual({ role_id: ROLE_ID });
                expect(f.roles.createRole).toHaveBeenLastCalledWith({
                    name: 'Support',
                    ownerScope: { kind: 'customer', customerId: '1000000001' },
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
                expect(f.authorizer.execute).toHaveBeenLastCalledWith({
                    accessToken: 'header.payload.signature',
                    requireRecentProof: true,
                });

                expect(
                    (
                        await f.post('/operator/customers/1000000001/tenants/acme/roles', {
                            name: 'Sales',
                        })
                    ).statusCode
                ).toBe(201);
                expect(f.roles.createRole).toHaveBeenLastCalledWith({
                    name: 'Sales',
                    ownerScope: {
                        kind: 'tenant',
                        customerId: '1000000001',
                        tenantId: 'acme',
                    },
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
            } finally {
                await f.close();
            }
        });

        it('rejects wrong bodies, content types and path ids before any use case runs', async () => {
            const f = await fixture();

            try {
                for (const body of [{}, { name: 1 }, { name: 'a', extra: true }, []]) {
                    expect((await f.post('/operator/customers/1000000001/roles', body)).statusCode, JSON.stringify(body)).toBe(
                        400
                    );
                }

                expect(
                    (
                        await f.app.inject({
                            method: 'POST',
                            url: '/operator/customers/1000000001/roles',
                            headers: { ...BEARER, 'content-type': 'text/plain' },
                            payload: 'Support',
                        })
                    ).statusCode
                ).toBe(415);
                expect((await f.post('/operator/customers/abc/roles', { name: 'x' })).statusCode).toBe(404);
                expect((await f.post('/operator/customers/1000000001/tenants/Bad_Tenant/roles', { name: 'x' })).statusCode).toBe(
                    404
                );
                expect(f.roles.createRole).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }
        });

        it('maps creation refusals: a rejected name is 400, a conflict or unavailable scope is 409', async () => {
            const f = await fixture();

            try {
                for (const [reasonCode, statusCode, error] of [
                    ['invalid-command', 400, 'invalid-request'],
                    ['role-already-exists', 409, 'role-already-exists'],
                    ['owner-scope-unavailable', 409, 'owner-scope-unavailable'],
                    ['actor-not-authorized', 403, 'forbidden'],
                ] as const) {
                    f.roles.createRole.mockReturnValueOnce({
                        status: 'denied',
                        reasonCode,
                        auditPersisted: true,
                    });
                    const response = await f.post('/operator/customers/1000000001/roles', { name: 'Support' });

                    expect(response.statusCode, reasonCode).toBe(statusCode);
                    expect(response.json()).toEqual({ error });
                }
            } finally {
                await f.close();
            }
        });

        it('deletes a role with 204 and maps its refusals', async () => {
            const f = await fixture();

            try {
                expect((await f.send('DELETE', `/operator/roles/${ROLE_ID}`)).statusCode).toBe(204);
                expect(f.roles.deleteRole).toHaveBeenCalledExactlyOnceWith({
                    roleId: ROLE_ID,
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });

                f.roles.deleteRole.mockReturnValueOnce({
                    status: 'denied',
                    reasonCode: 'role-not-found',
                    auditPersisted: true,
                });
                expect((await f.send('DELETE', `/operator/roles/${ROLE_ID}`)).statusCode).toBe(404);
                f.roles.deleteRole.mockReturnValueOnce({
                    status: 'denied',
                    reasonCode: 'invalid-command',
                    auditPersisted: true,
                });
                const notEmpty = await f.send('DELETE', `/operator/roles/${ROLE_ID}`);

                expect(notEmpty.statusCode).toBe(409);
                expect(notEmpty.json()).toEqual({ error: 'invalid-command' });
                expect((await f.send('DELETE', '/operator/roles/not-a-uuid')).statusCode).toBe(404);
                expect(f.roles.deleteRole).toHaveBeenCalledTimes(3);
            } finally {
                await f.close();
            }
        });
    });

    describe('permissions and denies', () => {
        it('routes the four exact-PermissionId changes to the matching use case method', async () => {
            const f = await fixture();

            try {
                const cases = [
                    ['PUT', 'permissions', 'addPermission'],
                    ['DELETE', 'permissions', 'removePermission'],
                    ['PUT', 'denies', 'addDeny'],
                    ['DELETE', 'denies', 'removeDeny'],
                ] as const;

                for (const [method, segment, useCase] of cases) {
                    const response = await f.send(method, `/operator/roles/${ROLE_ID}/${segment}/${PERMISSION_ID}`);

                    expect(response.statusCode, useCase).toBe(204);
                    expect(f.rolePermissions[useCase]).toHaveBeenCalledExactlyOnceWith({
                        roleId: ROLE_ID,
                        permissionId: PERMISSION_ID,
                        authenticatedOperator: OPERATOR,
                        origin: 'http',
                    });
                }
            } finally {
                await f.close();
            }
        });

        it('maps refusals and rejects malformed PermissionIds and role ids as 404 without running a use case', async () => {
            const f = await fixture();

            try {
                for (const [reasonCode, statusCode, error] of [
                    ['permission-not-found', 409, 'permission-not-found'],
                    ['permission-already-assigned', 409, 'permission-already-assigned'],
                    ['permission-not-assigned', 404, 'not-found'],
                    ['deny-not-found', 404, 'not-found'],
                    ['role-not-found', 404, 'not-found'],
                    ['invalid-command', 409, 'invalid-command'],
                    ['actor-not-authorized', 403, 'forbidden'],
                ] as const) {
                    f.rolePermissions.addPermission.mockReturnValueOnce({
                        status: 'denied',
                        reasonCode,
                        auditPersisted: true,
                    });
                    const response = await f.send('PUT', `/operator/roles/${ROLE_ID}/permissions/${PERMISSION_ID}`);

                    expect(response.statusCode, reasonCode).toBe(statusCode);
                    expect(response.json()).toEqual({ error });
                }

                f.rolePermissions.addPermission.mockClear();

                for (const url of [
                    `/operator/roles/${ROLE_ID}/permissions/CRM:Contact`,
                    `/operator/roles/${ROLE_ID}/permissions/crm:*`,
                    `/operator/roles/${ROLE_ID}/denies/crm::read`,
                    '/operator/roles/xyz/permissions/crm:contact.read',
                ]) {
                    expect((await f.send('PUT', url)).statusCode, url).toBe(404);
                }

                expect(f.rolePermissions.addPermission).not.toHaveBeenCalled();
                expect(f.rolePermissions.addDeny).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }
        });
    });

    describe('assignments', () => {
        it('assigns and unassigns a User or a machine principal, the principal coming only from the path', async () => {
            const f = await fixture();

            try {
                expect((await f.send('PUT', `/operator/roles/${ROLE_ID}/users/user-a`)).statusCode).toBe(204);
                expect(f.assignments.assignRole).toHaveBeenLastCalledWith({
                    roleId: ROLE_ID,
                    principal: { kind: 'user', userId: 'user-a' },
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
                expect((await f.send('DELETE', `/operator/roles/${ROLE_ID}/users/user-a`)).statusCode).toBe(204);
                expect(f.assignments.unassignRole).toHaveBeenLastCalledWith({
                    roleId: ROLE_ID,
                    principal: { kind: 'user', userId: 'user-a' },
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });

                expect(
                    (await f.send('PUT', `/operator/roles/${ROLE_ID}/machine-principals/${SERVICE_PRINCIPAL_ID}`)).statusCode
                ).toBe(204);
                expect(f.assignments.assignRole).toHaveBeenLastCalledWith({
                    roleId: ROLE_ID,
                    principal: {
                        kind: 'machine-principal',
                        servicePrincipalId: SERVICE_PRINCIPAL_ID,
                    },
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
                expect(
                    (await f.send('DELETE', `/operator/roles/${ROLE_ID}/machine-principals/${SERVICE_PRINCIPAL_ID}`)).statusCode
                ).toBe(204);
                expect(f.assignments.unassignRole).toHaveBeenLastCalledWith({
                    roleId: ROLE_ID,
                    principal: {
                        kind: 'machine-principal',
                        servicePrincipalId: SERVICE_PRINCIPAL_ID,
                    },
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
            } finally {
                await f.close();
            }
        });

        it('maps assignment refusals and rejects malformed ids as 404 without running a use case', async () => {
            const f = await fixture();

            try {
                for (const [reasonCode, statusCode, error] of [
                    ['assignment-already-exists', 409, 'assignment-already-exists'],
                    ['principal-unavailable', 409, 'principal-unavailable'],
                    ['scope-unavailable', 409, 'scope-unavailable'],
                    ['role-conflict', 409, 'role-conflict'],
                    ['role-not-found', 404, 'not-found'],
                    ['actor-not-authorized', 403, 'forbidden'],
                ] as const) {
                    f.assignments.assignRole.mockReturnValueOnce({
                        status: 'denied',
                        reasonCode,
                        auditPersisted: true,
                    });
                    const response = await f.send('PUT', `/operator/roles/${ROLE_ID}/users/user-a`);

                    expect(response.statusCode, reasonCode).toBe(statusCode);
                    expect(response.json()).toEqual({ error });
                }

                for (const [reasonCode, statusCode, error] of [
                    ['assignment-not-found', 404, 'not-found'],
                    ['last-administrator', 409, 'last-administrator'],
                ] as const) {
                    f.assignments.unassignRole.mockReturnValueOnce({
                        status: 'denied',
                        reasonCode,
                        auditPersisted: true,
                    });
                    const response = await f.send('DELETE', `/operator/roles/${ROLE_ID}/users/user-a`);

                    expect(response.statusCode, reasonCode).toBe(statusCode);
                    expect(response.json()).toEqual({ error });
                }

                f.assignments.assignRole.mockClear();
                f.assignments.unassignRole.mockClear();

                for (const url of [
                    `/operator/roles/${ROLE_ID}/users/bad%20id`,
                    `/operator/roles/${ROLE_ID}/machine-principals/not-a-uuid`,
                    '/operator/roles/xyz/users/user-a',
                ]) {
                    expect((await f.send('PUT', url)).statusCode, url).toBe(404);
                    expect((await f.send('DELETE', url)).statusCode, url).toBe(404);
                }

                expect(f.assignments.assignRole).not.toHaveBeenCalled();
                expect(f.assignments.unassignRole).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }
        });
    });

    describe('guard and availability', () => {
        it('answers 401, a generic 404 for a non-operator and 403 for stale proof before any use case runs', async () => {
            const f = await fixture();
            const calls = [
                (headers?: Record<string, string>) => f.post('/operator/customers/1000000001/roles', { name: 'x' }, headers),
                (headers?: Record<string, string>) => f.send('DELETE', `/operator/roles/${ROLE_ID}`, headers),
                (headers?: Record<string, string>) =>
                    f.send('PUT', `/operator/roles/${ROLE_ID}/permissions/${PERMISSION_ID}`, headers),
                (headers?: Record<string, string>) => f.send('PUT', `/operator/roles/${ROLE_ID}/users/user-a`, headers),
            ];

            try {
                for (const call of calls) {
                    expect((await call({})).statusCode).toBe(401);

                    f.authorizer.execute.mockResolvedValueOnce({
                        status: 'denied',
                        reason: 'not-operator',
                    });
                    expect((await call()).statusCode).toBe(404);

                    f.authorizer.execute.mockResolvedValueOnce({
                        status: 'denied',
                        reason: 'recent-proof-required',
                    });
                    expect((await call()).statusCode).toBe(403);

                    f.authorizer.execute.mockRejectedValueOnce(new Error('database detail'));
                    const outage = await call();

                    expect(outage.statusCode).toBe(503);
                    expect(outage.body).not.toContain('database');
                }

                expect(f.roles.createRole).not.toHaveBeenCalled();
                expect(f.roles.deleteRole).not.toHaveBeenCalled();
                expect(f.rolePermissions.addPermission).not.toHaveBeenCalled();
                expect(f.assignments.assignRole).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }
        });

        it('answers 503 without detail on failure or when a use case is not configured, and sets no-store', async () => {
            const f = await fixture();

            try {
                f.roles.deleteRole.mockImplementationOnce(() => {
                    throw new Error('database detail');
                });
                const outage = await f.send('DELETE', `/operator/roles/${ROLE_ID}`);

                expect(outage.statusCode).toBe(503);
                expect(outage.body).not.toContain('database');
                expect(outage.headers['cache-control']).toContain('no-store');
            } finally {
                await f.close();
            }

            const unconfigured = await fixture({
                roles: null,
                rolePermissions: null,
                assignments: null,
            });

            try {
                expect(
                    (
                        await unconfigured.post('/operator/customers/1000000001/roles', {
                            name: 'x',
                        })
                    ).statusCode
                ).toBe(503);
                expect((await unconfigured.send('DELETE', `/operator/roles/${ROLE_ID}`)).statusCode).toBe(503);
                expect((await unconfigured.send('PUT', `/operator/roles/${ROLE_ID}/denies/${PERMISSION_ID}`)).statusCode).toBe(
                    503
                );
                expect((await unconfigured.send('PUT', `/operator/roles/${ROLE_ID}/users/user-a`)).statusCode).toBe(503);
            } finally {
                await unconfigured.close();
            }
        });
    });
});

type Overrides = Partial<{
    authorizer: unknown;
    roles: unknown;
    rolePermissions: unknown;
    assignments: unknown;
}>;

const completed = (): unknown => ({ status: 'completed', value: {} });

const fixture = async (overrides: Overrides = {}) => {
    const authorizer = {
        execute: vi.fn(async (): Promise<unknown> => ({
            status: 'allowed',
            principal: OPERATOR,
        })),
    };
    const roles = {
        createRole: vi.fn((_command: unknown): unknown => ({
            status: 'completed',
            value: { roleId: ROLE_ID },
        })),
        deleteRole: vi.fn((_command: unknown): unknown => completed()),
    };
    const rolePermissions = {
        addPermission: vi.fn((_command: unknown): unknown => completed()),
        removePermission: vi.fn((_command: unknown): unknown => completed()),
        addDeny: vi.fn((_command: unknown): unknown => completed()),
        removeDeny: vi.fn((_command: unknown): unknown => completed()),
    };
    const assignments = {
        assignRole: vi.fn((_command: unknown): unknown => completed()),
        unassignRole: vi.fn((_command: unknown): unknown => completed()),
    };
    const testingModule = await Test.createTestingModule({
        controllers: [OperatorRoleController],
        providers: [
            {
                provide: IAM_DI_TOKENS.PLATFORM_OPERATOR_AUTHORIZER,
                useValue: 'authorizer' in overrides ? overrides.authorizer : authorizer,
            },
            {
                provide: IAM_DI_TOKENS.ROLE_MANAGER,
                useValue: 'roles' in overrides ? overrides.roles : roles,
            },
            {
                provide: IAM_DI_TOKENS.ROLE_PERMISSION_MANAGER,
                useValue: 'rolePermissions' in overrides ? overrides.rolePermissions : rolePermissions,
            },
            {
                provide: IAM_DI_TOKENS.ROLE_ASSIGNMENT_MANAGER,
                useValue: 'assignments' in overrides ? overrides.assignments : assignments,
            },
        ],
    }).compile();
    const nest = testingModule.createNestApplication(new FastifyAdapter());
    await nest.init();
    const app = nest.getHttpAdapter().getInstance();

    return {
        app,
        authorizer,
        roles,
        rolePermissions,
        assignments,
        close: () => nest.close(),
        post: (url: string, body: unknown, headers: Record<string, string> = JSON_HEADERS) =>
            app.inject({ method: 'POST', url, headers, payload: body as never }),
        send: (method: 'PUT' | 'DELETE', url: string, headers: Record<string, string> = BEARER) =>
            app.inject({ method, url, headers }),
    };
};
