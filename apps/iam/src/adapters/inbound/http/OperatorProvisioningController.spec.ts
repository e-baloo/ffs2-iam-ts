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
import { HttpErrorBodySchema } from '../../../contracts/http/CommonHttpContract';
import {
    CreateCustomerMembershipResponseSchema,
    CreateTenantMembershipResponseSchema,
    CreateUserResponseSchema,
} from '../../../contracts/http/OperatorProvisioningHttpContract';
import { OperatorProvisioningController } from './OperatorProvisioningController';

const BEARER = { authorization: 'Bearer header.payload.signature' };
const JSON_HEADERS = { ...BEARER, 'content-type': 'application/json' };
const OPERATOR = Object.freeze({ userId: 'operator-1', sessionId: 'session-1', customerId: '1000000009' });
const USER_ID = '018f47a2-7b3c-7def-8abc-00000000c001';
const IDENTITY = { issuer: 'https://issuer.example.test/realm', subject: 'subject-alice' };

describe('OperatorProvisioningController (ADR-086)', () => {
    it('creates a User from the exact identity with the http origin and never echoes it', async () => {
        const f = await fixture();

        try {
            const response = await f.post('/operator/users', IDENTITY);

            expect(response.statusCode).toBe(201);
            expect(response.json()).toEqual({ userId: USER_ID });
            expect(CreateUserResponseSchema.safeParse(response.json()).success).toBe(true);
            expect(f.users.execute).toHaveBeenCalledExactlyOnceWith({
                issuer: IDENTITY.issuer,
                subject: IDENTITY.subject,
                authenticatedOperator: OPERATOR,
                origin: 'http',
            });
            expect(f.authorizer.execute).toHaveBeenLastCalledWith({
                accessToken: 'header.payload.signature',
                requireRecentProof: true,
            });
            expect(response.body).not.toContain('subject-alice');
        } finally {
            await f.close();
        }
    });

    it('adds a User to the path customer, with an optional label, and to a tenant of that customer', async () => {
        const f = await fixture();

        try {
            const customer = await f.post('/operator/customers/1000000001/memberships', { userId: USER_ID, displayLabel: 'Alice Martin' });

            expect(customer.statusCode).toBe(201);
            expect(customer.json()).toEqual({ userId: USER_ID, customerId: '1000000001' });
            expect(CreateCustomerMembershipResponseSchema.safeParse(customer.json()).success).toBe(true);
            expect(f.customerMemberships.execute).toHaveBeenCalledExactlyOnceWith({
                customerId: '1000000001',
                userId: USER_ID,
                displayLabel: 'Alice Martin',
                authenticatedOperator: OPERATOR,
                origin: 'http',
            });

            const unlabelled = await f.post('/operator/customers/1000000001/memberships', { userId: USER_ID });

            expect(unlabelled.statusCode).toBe(201);
            expect(f.customerMemberships.execute).toHaveBeenLastCalledWith({
                customerId: '1000000001',
                userId: USER_ID,
                authenticatedOperator: OPERATOR,
                origin: 'http',
            });

            const tenant = await f.post('/operator/customers/1000000001/tenants/paris/memberships', { userId: USER_ID });

            expect(tenant.statusCode).toBe(201);
            expect(tenant.json()).toEqual({ userId: USER_ID, customerId: '1000000001', tenantId: 'paris' });
            expect(CreateTenantMembershipResponseSchema.safeParse(tenant.json()).success).toBe(true);
            expect(f.tenantMemberships.execute).toHaveBeenCalledExactlyOnceWith({
                customerId: '1000000001',
                tenantId: 'paris',
                userId: USER_ID,
                authenticatedOperator: OPERATOR,
                origin: 'http',
            });
        } finally {
            await f.close();
        }
    });

    it('rejects wrong bodies, content types and path ids before any use case runs', async () => {
        const f = await fixture();
        const routes: readonly (readonly [string, readonly unknown[]])[] = [
            ['/operator/users', [{}, { issuer: 'https://i' }, { issuer: 1, subject: 's' }, { ...IDENTITY, password: 'x' }, []]],
            [
                '/operator/customers/1000000001/memberships',
                [{}, { userId: 'not-a-uuid' }, { userId: USER_ID, displayLabel: '' }, { userId: USER_ID, extra: 1 }, { userId: 1 }],
            ],
            ['/operator/customers/1000000001/tenants/paris/memberships', [{}, { userId: 'x' }, { userId: USER_ID, displayLabel: 'x' }]],
        ];

        try {
            for (const [url, bodies] of routes) {
                for (const body of bodies) {
                    expect((await f.post(url, body)).statusCode, `${url} ${JSON.stringify(body)}`).toBe(400);
                }

                expect(
                    (
                        await f.app.inject({
                            method: 'POST',
                            url,
                            headers: { ...BEARER, 'content-type': 'text/plain' },
                            payload: 'x',
                        })
                    ).statusCode
                ).toBe(415);
            }

            expect((await f.post('/operator/customers/abc/memberships', { userId: USER_ID })).statusCode).toBe(404);
            expect((await f.post('/operator/customers/abc/tenants/paris/memberships', { userId: USER_ID })).statusCode).toBe(404);
            expect((await f.post('/operator/customers/1000000001/tenants/Not%20Slug/memberships', { userId: USER_ID })).statusCode).toBe(404);
            expect(f.users.execute).not.toHaveBeenCalled();
            expect(f.customerMemberships.execute).not.toHaveBeenCalled();
            expect(f.tenantMemberships.execute).not.toHaveBeenCalled();
        } finally {
            await f.close();
        }
    });

    it('maps every refusal to a status and a reason without echoing any attempted value', async () => {
        const f = await fixture();
        const table = [
            [f.users, '/operator/users', IDENTITY, [
                ['actor-not-authorized', 403, 'forbidden'],
                ['invalid-command', 400, 'invalid-request'],
                ['external-identity-already-bound', 409, 'external-identity-already-bound'],
                ['user-id-already-exists', 409, 'user-id-already-exists'],
            ]],
            [f.customerMemberships, '/operator/customers/1000000001/memberships', { userId: USER_ID }, [
                ['actor-not-authorized', 403, 'forbidden'],
                ['invalid-command', 400, 'invalid-request'],
                ['customer-unavailable', 404, 'not-found'],
                ['user-unavailable', 409, 'user-unavailable'],
                ['membership-already-exists', 409, 'membership-already-exists'],
            ]],
            [f.tenantMemberships, '/operator/customers/1000000001/tenants/paris/memberships', { userId: USER_ID }, [
                ['actor-not-authorized', 403, 'forbidden'],
                ['invalid-command', 400, 'invalid-request'],
                ['customer-unavailable', 404, 'not-found'],
                ['tenant-unavailable', 404, 'not-found'],
                ['user-unavailable', 409, 'user-unavailable'],
                ['customer-membership-unavailable', 409, 'customer-membership-unavailable'],
                ['tenant-membership-already-exists', 409, 'tenant-membership-already-exists'],
            ]],
        ] as const;

        try {
            for (const [service, url, body, refusals] of table) {
                for (const [reasonCode, statusCode, error] of refusals) {
                    service.execute.mockReturnValueOnce({ status: 'denied', reasonCode, auditPersisted: true });

                    const response = await f.post(url, body);

                    expect(response.statusCode, `${url} ${reasonCode}`).toBe(statusCode);
                    expect(response.json()).toEqual({ error });
                    expect(HttpErrorBodySchema.safeParse(response.json()).success).toBe(true);
                }
            }
        } finally {
            await f.close();
        }
    });

    it('answers 401, a generic 404 for a non-operator and 403 for stale proof before any use case runs', async () => {
        const f = await fixture();
        const writes = [
            (headers?: Record<string, string>) => f.post('/operator/users', IDENTITY, headers),
            (headers?: Record<string, string>) => f.post('/operator/customers/1000000001/memberships', { userId: USER_ID }, headers),
            (headers?: Record<string, string>) =>
                f.post('/operator/customers/1000000001/tenants/paris/memberships', { userId: USER_ID }, headers),
        ];

        try {
            for (const call of writes) {
                expect((await call({})).statusCode).toBe(401);
                f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'not-operator' });
                expect((await call()).statusCode).toBe(404);
                f.authorizer.execute.mockRejectedValueOnce(new Error('database detail'));

                const outage = await call();

                expect(outage.statusCode).toBe(503);
                expect(outage.body).not.toContain('database');
                f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'recent-proof-required' });
                expect((await call()).statusCode).toBe(403);
            }

            expect(f.users.execute).not.toHaveBeenCalled();
            expect(f.customerMemberships.execute).not.toHaveBeenCalled();
            expect(f.tenantMemberships.execute).not.toHaveBeenCalled();
        } finally {
            await f.close();
        }
    });

    it('answers 503 without detail when a use case fails or is not configured', async () => {
        const f = await fixture();

        try {
            f.users.execute.mockImplementationOnce(() => {
                throw new Error('storage failure with secret detail');
            });

            const failed = await f.post('/operator/users', IDENTITY);

            expect(failed.statusCode).toBe(503);
            expect(failed.body).not.toContain('secret detail');
        } finally {
            await f.close();
        }

        const unconfigured = await fixture({ users: null, customerMemberships: null, tenantMemberships: null });

        try {
            for (const [url, body] of [
                ['/operator/users', IDENTITY],
                ['/operator/customers/1000000001/memberships', { userId: USER_ID }],
                ['/operator/customers/1000000001/tenants/paris/memberships', { userId: USER_ID }],
            ] as const) {
                expect((await unconfigured.post(url, body)).statusCode, url).toBe(503);
            }
        } finally {
            await unconfigured.close();
        }
    });
});

type Overrides = Partial<Record<'users' | 'customerMemberships' | 'tenantMemberships', null>>;

const fixture = async (overrides: Overrides = {}) => {
    const authorizer = {
        execute: vi.fn(async (): Promise<unknown> => ({ status: 'allowed', principal: OPERATOR })),
    };
    const service = (value: Record<string, string>) => ({
        execute: vi.fn((_command: unknown): unknown => ({ status: 'completed', value })),
    });
    const users = service({ userId: USER_ID });
    const customerMemberships = service({ userId: USER_ID, customerId: '1000000001' });
    const tenantMemberships = service({ userId: USER_ID, customerId: '1000000001', tenantId: 'paris' });
    const testingModule = await Test.createTestingModule({
        controllers: [OperatorProvisioningController],
        providers: [
            { provide: IAM_DI_TOKENS.PLATFORM_OPERATOR_AUTHORIZER, useValue: authorizer },
            { provide: IAM_DI_TOKENS.OPERATOR_USER_PROVISIONER, useValue: 'users' in overrides ? overrides.users : users },
            {
                provide: IAM_DI_TOKENS.OPERATOR_CUSTOMER_MEMBERSHIP_CREATOR,
                useValue: 'customerMemberships' in overrides ? overrides.customerMemberships : customerMemberships,
            },
            {
                provide: IAM_DI_TOKENS.OPERATOR_TENANT_MEMBERSHIP_CREATOR,
                useValue: 'tenantMemberships' in overrides ? overrides.tenantMemberships : tenantMemberships,
            },
        ],
    }).compile();
    const nest = testingModule.createNestApplication(new FastifyAdapter());
    await nest.init();
    const app = nest.getHttpAdapter().getInstance();

    return {
        app,
        authorizer,
        users,
        customerMemberships,
        tenantMemberships,
        close: () => nest.close(),
        post: (url: string, body: unknown, headers: Record<string, string> = JSON_HEADERS) =>
            app.inject({ method: 'POST', url, headers, payload: body as never }),
    };
};
