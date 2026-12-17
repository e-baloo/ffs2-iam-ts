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
import { OperatorReadController } from './OperatorReadController';

const BEARER = { authorization: 'Bearer header.payload.signature' };
const OPERATOR = Object.freeze({ userId: 'operator-1', sessionId: 'session-1' });
const CUSTOMER = '1000000001';
const ROLE_ID = '018f47a2-7b3c-7def-8abc-00000000a001';
const PAGE = Object.freeze({ items: [], pagination: { page: 1, page_size: 25, total_items: 0, total_pages: 0 } });

const PAGED = new Set([
    'catalogs',
    'catalog permissions',
    'customer approvals',
    'approval permissions',
    'roles',
    'role permissions',
    'role assignments',
]);

/** Every route, its path (with a placeholder query slot) and the service call it must make. */
const ROUTES = [
    ['catalogs', '/operator/permission-catalogs', 'catalogs.listCatalogs', [{}]],
    ['catalog', '/operator/permission-catalogs/crm', 'catalogs.getCatalog', ['crm']],
    ['catalog permissions', '/operator/permission-catalogs/crm/permissions', 'catalogs.listCatalogPermissions', ['crm', {}]],
    [
        'customer approvals',
        `/operator/customers/${CUSTOMER}/permission-catalogs`,
        'catalogs.listCustomerApprovals',
        [CUSTOMER, {}],
    ],
    [
        'customer approval',
        `/operator/customers/${CUSTOMER}/permission-catalogs/crm/approval`,
        'catalogs.getCustomerApproval',
        [CUSTOMER, 'crm'],
    ],
    [
        'approval permissions',
        `/operator/customers/${CUSTOMER}/permission-catalogs/crm/approval/permissions`,
        'catalogs.listCustomerApprovalPermissions',
        [CUSTOMER, 'crm', {}],
    ],
    ['roles', `/operator/customers/${CUSTOMER}/roles`, 'roles.execute', [{ customerId: CUSTOMER }]],
    [
        'role',
        `/operator/customers/${CUSTOMER}/roles/${ROLE_ID}`,
        'roleReader.getRole',
        [{ customerId: CUSTOMER, roleId: ROLE_ID }],
    ],
    [
        'role permissions',
        `/operator/customers/${CUSTOMER}/roles/${ROLE_ID}/permissions`,
        'roleReader.listRolePermissions',
        [{ customerId: CUSTOMER, roleId: ROLE_ID }],
    ],
    [
        'role assignments',
        `/operator/customers/${CUSTOMER}/roles/${ROLE_ID}/assignments`,
        'assignments.execute',
        [{ customerId: CUSTOMER, roleId: ROLE_ID }],
    ],
] as const;

describe('OperatorReadController (ADR-074)', () => {
    it.each(ROUTES)(
        '%s: returns the service result, with the path ids and the page query, for an operator without fresh proof',
        async (name, url, call, args) => {
            const f = await fixture();

            try {
                const response = await f.get(`${url}${PAGED.has(name) ? '?page=2&page_size=10' : ''}`);

                expect(response.statusCode).toBe(200);
                expect(response.json()).toEqual(PAGE);
                expect(response.headers['cache-control']).toContain('no-store');
                expect(f.authorizer.execute).toHaveBeenLastCalledWith({
                    accessToken: 'header.payload.signature',
                    requireRecentProof: false,
                });

                const expected = args.map(arg =>
                    typeof arg === 'object' ? { ...arg, ...(PAGED.has(name) ? { page: 2, page_size: 10 } : {}) } : arg
                );

                expect(f.fn(call)).toHaveBeenCalledExactlyOnceWith(...expected);
            } finally {
                await f.close();
            }
        }
    );

    it.each(ROUTES)('%s: answers 404 for an absent target, 503 without detail on failure', async (_name, url, call) => {
        const f = await fixture();

        try {
            f.fn(call).mockReturnValueOnce(undefined);
            const absent = await f.get(url);

            expect(absent.statusCode).toBe(404);

            f.fn(call).mockImplementationOnce(() => {
                throw new Error('database detail');
            });
            const outage = await f.get(url);

            expect(outage.statusCode).toBe(503);
            expect(outage.body).not.toContain('database');
        } finally {
            await f.close();
        }
    });

    it('rejects unknown or malformed page parameters with 400 before reading, on every collection route', async () => {
        const f = await fixture();

        try {
            for (const [, url] of ROUTES.filter(([name]) => PAGED.has(name))) {
                for (const query of ['?page=0', '?page_size=9', '?page_size=101', '?page=x', '?sort=name', '?page=1&page=2']) {
                    expect((await f.get(`${url}${query}`)).statusCode, `${url}${query}`).toBe(400);
                }
            }

            expect(f.allCalls()).toBe(0);
        } finally {
            await f.close();
        }
    });

    it('answers 404 for malformed path ids without reading anything', async () => {
        const f = await fixture();

        try {
            for (const url of [
                '/operator/permission-catalogs/Bad_Name',
                '/operator/permission-catalogs/Bad_Name/permissions',
                '/operator/customers/abc/permission-catalogs',
                '/operator/customers/abc/permission-catalogs/crm/approval',
                `/operator/customers/${CUSTOMER}/permission-catalogs/Bad_Name/approval/permissions`,
                '/operator/customers/abc/roles',
                `/operator/customers/${CUSTOMER}/roles/not-a-uuid`,
                `/operator/customers/${CUSTOMER}/roles/not-a-uuid/permissions`,
                `/operator/customers/${CUSTOMER}/roles/not-a-uuid/assignments`,
            ]) {
                const response = await f.get(url);

                expect(response.statusCode, url).toBe(404);
                expect(response.json()).toEqual({ error: 'not-found' });
            }

            expect(f.allCalls()).toBe(0);
        } finally {
            await f.close();
        }
    });

    it('requires an active operator: 401 anonymous, generic 404 for a non-operator, nothing read either way', async () => {
        const f = await fixture();

        try {
            for (const [, url] of ROUTES) {
                const anonymous = await f.get(url, {});

                expect(anonymous.statusCode).toBe(401);
                expect(anonymous.headers['www-authenticate']).toBe('Bearer');

                f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'not-operator' });
                const hidden = await f.get(url);

                expect(hidden.statusCode).toBe(404);
                expect(hidden.json()).toEqual({ error: 'not-found' });
            }

            expect(f.allCalls()).toBe(0);
        } finally {
            await f.close();
        }
    });
});

const fixture = async () => {
    const authorizer = { execute: vi.fn(async (): Promise<unknown> => ({ status: 'allowed', principal: OPERATOR })) };
    const read = (): unknown => PAGE;
    const catalogs = {
        listCatalogs: vi.fn(read),
        getCatalog: vi.fn(read),
        listCatalogPermissions: vi.fn(read),
        listCustomerApprovals: vi.fn(read),
        getCustomerApproval: vi.fn(read),
        listCustomerApprovalPermissions: vi.fn(read),
    };
    const roles = { execute: vi.fn(read) };
    const roleReader = { getRole: vi.fn(read), listRolePermissions: vi.fn(read) };
    const assignments = { execute: vi.fn(read) };
    const services = { catalogs, roles, roleReader, assignments } as unknown as Record<
        string,
        Record<string, ReturnType<typeof vi.fn>>
    >;
    const testingModule = await Test.createTestingModule({
        controllers: [OperatorReadController],
        providers: [
            { provide: IAM_DI_TOKENS.PLATFORM_OPERATOR_AUTHORIZER, useValue: authorizer },
            { provide: IAM_DI_TOKENS.PERMISSION_CATALOG_READER, useValue: catalogs },
            { provide: IAM_DI_TOKENS.CUSTOMER_ROLE_LISTER, useValue: roles },
            { provide: IAM_DI_TOKENS.CUSTOMER_ROLE_READER, useValue: roleReader },
            { provide: IAM_DI_TOKENS.ROLE_ASSIGNMENT_LISTER, useValue: assignments },
        ],
    }).compile();
    const nest = testingModule.createNestApplication(new FastifyAdapter());
    await nest.init();
    const app = nest.getHttpAdapter().getInstance();

    return {
        authorizer,
        close: () => nest.close(),
        get: (url: string, headers: Record<string, string> = BEARER) => app.inject({ method: 'GET', url, headers }),
        fn: (path: string) => {
            const [service, method] = path.split('.') as [string, string];

            return services[service]![method]!;
        },
        allCalls: () =>
            Object.values(services)
                .flatMap(service => Object.values(service))
                .reduce((total, mock) => total + mock.mock.calls.length, 0),
    };
};
