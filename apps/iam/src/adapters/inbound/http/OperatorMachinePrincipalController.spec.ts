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
    AddMachineClientBindingResponseSchema,
    CreateMachinePrincipalResponseSchema,
} from '../../../contracts/http/MachinePrincipalHttpContract';
import { OperatorMachinePrincipalController } from './OperatorMachinePrincipalController';

const BEARER = { authorization: 'Bearer header.payload.signature' };
const JSON_HEADERS = { ...BEARER, 'content-type': 'application/json' };
const OPERATOR = Object.freeze({ userId: 'operator-1', sessionId: 'session-1', customerId: '1000000009' });
const PRINCIPAL_ID = '018f47a2-7b3c-7def-8abc-00000000a001';
const BINDING_ID = '018f47a2-7b3c-7def-8abc-00000000a002';
const IDENTITY = { issuer: 'https://issuer.example.test/realm', clientIdentifier: 'invoice-worker-v1' };
const PAGE = { items: [], pagination: { page: 1, pageSize: 25, totalItems: 0, totalPages: 0 } };

describe('OperatorMachinePrincipalController (ADR-078)', () => {
    describe('writes', () => {
        it('creates a principal from the path customer with the http origin and never echoes the identity', async () => {
            const f = await fixture();

            try {
                const response = await f.post('/operator/customers/1000000001/machine-principals', IDENTITY);

                expect(response.statusCode).toBe(201);
                expect(response.json()).toEqual({ servicePrincipalId: PRINCIPAL_ID, bindingId: BINDING_ID });
                expect(CreateMachinePrincipalResponseSchema.safeParse(response.json()).success).toBe(true);
                expect(f.creator.execute).toHaveBeenCalledExactlyOnceWith({
                    customerId: '1000000001',
                    issuer: IDENTITY.issuer,
                    clientIdentifier: IDENTITY.clientIdentifier,
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
                expect(f.authorizer.execute).toHaveBeenLastCalledWith({
                    accessToken: 'header.payload.signature',
                    requireRecentProof: true,
                });
                expect(response.body).not.toContain('invoice-worker');
            } finally {
                await f.close();
            }
        });

        it('adds an overlap binding and retires one, answering 204 for a retirement', async () => {
            const f = await fixture();

            try {
                const added = await f.post(`/operator/machine-principals/${PRINCIPAL_ID}/bindings`, IDENTITY);

                expect(added.statusCode).toBe(201);
                expect(added.json()).toEqual({ bindingId: BINDING_ID });
                expect(AddMachineClientBindingResponseSchema.safeParse(added.json()).success).toBe(true);
                expect(f.adder.execute).toHaveBeenCalledExactlyOnceWith({
                    servicePrincipalId: PRINCIPAL_ID,
                    issuer: IDENTITY.issuer,
                    clientIdentifier: IDENTITY.clientIdentifier,
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });

                const retired = await f.send('DELETE', `/operator/machine-principals/${PRINCIPAL_ID}/bindings/${BINDING_ID}`);

                expect(retired.statusCode).toBe(204);
                expect(retired.body).toBe('');
                expect(f.retirer.execute).toHaveBeenCalledExactlyOnceWith({
                    servicePrincipalId: PRINCIPAL_ID,
                    bindingId: BINDING_ID,
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
            } finally {
                await f.close();
            }
        });

        it('retires a whole principal with a 204 and the http origin, and answers the same 204 on a repeat', async () => {
            const f = await fixture();

            try {
                const retired = await f.send('DELETE', `/operator/machine-principals/${PRINCIPAL_ID}`);

                expect(retired.statusCode).toBe(204);
                expect(retired.body).toBe('');
                expect(f.principalRetirer.execute).toHaveBeenCalledExactlyOnceWith({
                    servicePrincipalId: PRINCIPAL_ID,
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });

                f.principalRetirer.execute.mockReturnValueOnce({
                    status: 'completed',
                    value: { servicePrincipalId: PRINCIPAL_ID, retired: false, retiredBindingCount: 0 },
                });
                expect((await f.send('DELETE', `/operator/machine-principals/${PRINCIPAL_ID}`)).statusCode).toBe(204);

                for (const [reasonCode, statusCode, error] of [
                    ['actor-not-authorized', 403, 'forbidden'],
                    ['principal-not-found', 404, 'not-found'],
                    ['invalid-command', 400, 'invalid-request'],
                ] as const) {
                    f.principalRetirer.execute.mockReturnValueOnce({ status: 'denied', reasonCode, auditPersisted: true });
                    const response = await f.send('DELETE', `/operator/machine-principals/${PRINCIPAL_ID}`);
                    expect(response.statusCode, reasonCode).toBe(statusCode);
                    expect(response.json()).toEqual({ error });
                }

                f.principalRetirer.execute.mockClear();
                expect((await f.send('DELETE', '/operator/machine-principals/not-an-id')).statusCode).toBe(404);
                expect(f.principalRetirer.execute).not.toHaveBeenCalled();

                f.principalRetirer.execute.mockImplementationOnce(() => {
                    throw new Error('database detail');
                });
                const outage = await f.send('DELETE', `/operator/machine-principals/${PRINCIPAL_ID}`);
                expect(outage.statusCode).toBe(503);
                expect(outage.body).not.toContain('database');
            } finally {
                await f.close();
            }

            const unconfigured = await fixture({ principalRetirer: null });

            try {
                expect((await unconfigured.send('DELETE', `/operator/machine-principals/${PRINCIPAL_ID}`)).statusCode).toBe(503);
            } finally {
                await unconfigured.close();
            }
        });

        it('rejects wrong bodies, content types and path ids before any use case runs', async () => {
            const f = await fixture();
            const createUrl = '/operator/customers/1000000001/machine-principals';
            const addUrl = `/operator/machine-principals/${PRINCIPAL_ID}/bindings`;

            try {
                for (const url of [createUrl, addUrl]) {
                    for (const body of [
                        {},
                        { issuer: 'https://i' },
                        { issuer: 1, clientIdentifier: 'c' },
                        { ...IDENTITY, client_secret: 'secret' },
                        [],
                    ]) {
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

                expect((await f.post('/operator/customers/abc/machine-principals', IDENTITY)).statusCode).toBe(404);
                expect((await f.post('/operator/machine-principals/not-a-uuid/bindings', IDENTITY)).statusCode).toBe(404);
                expect(
                    (await f.send('DELETE', `/operator/machine-principals/not-a-uuid/bindings/${BINDING_ID}`)).statusCode
                ).toBe(404);
                expect((await f.send('DELETE', `/operator/machine-principals/${PRINCIPAL_ID}/bindings/nope`)).statusCode).toBe(
                    404
                );
                expect(f.creator.execute).not.toHaveBeenCalled();
                expect(f.adder.execute).not.toHaveBeenCalled();
                expect(f.retirer.execute).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }
        });

        it('maps every refusal without leaking the registered identity', async () => {
            const f = await fixture();

            try {
                const creation = [
                    ['actor-not-authorized', 403, 'forbidden'],
                    ['invalid-command', 400, 'invalid-request'],
                    ['customer-unavailable', 404, 'not-found'],
                    ['client-identity-already-bound', 409, 'client-identity-already-bound'],
                    ['machine-principal-already-exists', 409, 'machine-principal-already-exists'],
                ] as const;
                const binding = [
                    ['actor-not-authorized', 403, 'forbidden'],
                    ['invalid-command', 400, 'invalid-request'],
                    ['machine-principal-unavailable', 404, 'not-found'],
                    ['client-identity-already-bound', 409, 'client-identity-already-bound'],
                    ['active-binding-limit-reached', 409, 'active-binding-limit-reached'],
                ] as const;

                for (const [reasonCode, statusCode, error] of creation) {
                    f.creator.execute.mockReturnValueOnce({ status: 'denied', reasonCode, auditPersisted: true });
                    const response = await f.post('/operator/customers/1000000001/machine-principals', IDENTITY);
                    expect(response.statusCode, reasonCode).toBe(statusCode);
                    expect(response.json()).toEqual({ error });
                    expect(HttpErrorBodySchema.safeParse(response.json()).success).toBe(true);
                }

                for (const [reasonCode, statusCode, error] of binding) {
                    f.adder.execute.mockReturnValueOnce({ status: 'denied', reasonCode, auditPersisted: true });
                    const response = await f.post(`/operator/machine-principals/${PRINCIPAL_ID}/bindings`, IDENTITY);
                    expect(response.statusCode, reasonCode).toBe(statusCode);
                    expect(response.json()).toEqual({ error });
                }

                for (const [reasonCode, statusCode, error] of [
                    ['actor-not-authorized', 403, 'forbidden'],
                    ['binding-not-found', 404, 'not-found'],
                    ['invalid-command', 400, 'invalid-request'],
                ] as const) {
                    f.retirer.execute.mockReturnValueOnce({ status: 'denied', reasonCode, auditPersisted: true });
                    const response = await f.send(
                        'DELETE',
                        `/operator/machine-principals/${PRINCIPAL_ID}/bindings/${BINDING_ID}`
                    );
                    expect(response.statusCode, reasonCode).toBe(statusCode);
                    expect(response.json()).toEqual({ error });
                }
            } finally {
                await f.close();
            }
        });
    });

    describe('reads', () => {
        it('pages a customer’s principals with the default or requested page, and reads one without proof freshness', async () => {
            const f = await fixture();

            try {
                const list = await f.get('/operator/customers/1000000001/machine-principals?page=2&pageSize=10');

                expect(list.statusCode).toBe(200);
                expect(list.json()).toEqual(PAGE);
                expect(f.reader.listCustomerPrincipals).toHaveBeenLastCalledWith('1000000001', { page: 2, pageSize: 10 });
                expect(f.authorizer.execute).toHaveBeenLastCalledWith({
                    accessToken: 'header.payload.signature',
                    requireRecentProof: false,
                });
                expect((await f.get('/operator/customers/1000000001/machine-principals')).statusCode).toBe(200);

                const one = await f.get(`/operator/machine-principals/${PRINCIPAL_ID}`);

                expect(one.statusCode).toBe(200);
                expect(one.json()).toEqual({ servicePrincipalId: PRINCIPAL_ID });
                expect((await f.get(`/operator/machine-principals/${PRINCIPAL_ID}/bindings?pageSize=100`)).statusCode).toBe(200);
                expect(f.reader.listBindings).toHaveBeenLastCalledWith(PRINCIPAL_ID, { pageSize: 100 });
            } finally {
                await f.close();
            }
        });

        it('answers 400 for a bad query, and 404 for a malformed or absent target, reading nothing for a malformed id', async () => {
            const f = await fixture();

            try {
                for (const query of ['?page=0', '?pageSize=9', '?pageSize=101', '?other=1', '?page=1&page=2']) {
                    expect((await f.get(`/operator/customers/1000000001/machine-principals${query}`)).statusCode, query).toBe(
                        400
                    );
                    expect((await f.get(`/operator/machine-principals/${PRINCIPAL_ID}/bindings${query}`)).statusCode, query).toBe(
                        400
                    );
                }

                expect((await f.get('/operator/customers/abc/machine-principals')).statusCode).toBe(404);
                expect((await f.get('/operator/machine-principals/nope')).statusCode).toBe(404);
                expect((await f.get('/operator/machine-principals/nope/bindings')).statusCode).toBe(404);
                expect(f.reader.listCustomerPrincipals).not.toHaveBeenCalled();
                expect(f.reader.getPrincipal).not.toHaveBeenCalled();
                expect(f.reader.listBindings).not.toHaveBeenCalled();

                f.reader.getPrincipal.mockReturnValueOnce(undefined);
                f.reader.listBindings.mockReturnValueOnce(undefined);
                expect((await f.get(`/operator/machine-principals/${PRINCIPAL_ID}`)).statusCode).toBe(404);
                expect((await f.get(`/operator/machine-principals/${PRINCIPAL_ID}/bindings`)).statusCode).toBe(404);
            } finally {
                await f.close();
            }
        });
    });

    describe('guard and availability', () => {
        it('answers 401, a generic 404 for a non-operator and 403 for stale proof (writes only) before any use case runs', async () => {
            const f = await fixture();
            const writes = [
                (headers?: Record<string, string>) =>
                    f.post('/operator/customers/1000000001/machine-principals', IDENTITY, headers),
                (headers?: Record<string, string>) =>
                    f.post(`/operator/machine-principals/${PRINCIPAL_ID}/bindings`, IDENTITY, headers),
                (headers?: Record<string, string>) =>
                    f.send('DELETE', `/operator/machine-principals/${PRINCIPAL_ID}/bindings/${BINDING_ID}`, headers),
            ];
            const reads = [
                (headers?: Record<string, string>) => f.get('/operator/customers/1000000001/machine-principals', headers),
                (headers?: Record<string, string>) => f.get(`/operator/machine-principals/${PRINCIPAL_ID}`, headers),
                (headers?: Record<string, string>) => f.get(`/operator/machine-principals/${PRINCIPAL_ID}/bindings`, headers),
            ];

            try {
                for (const call of [...writes, ...reads]) {
                    expect((await call({})).statusCode).toBe(401);
                    f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'not-operator' });
                    expect((await call()).statusCode).toBe(404);
                    f.authorizer.execute.mockRejectedValueOnce(new Error('database detail'));
                    const outage = await call();
                    expect(outage.statusCode).toBe(503);
                    expect(outage.body).not.toContain('database');
                }

                for (const call of writes) {
                    f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'recent-proof-required' });
                    expect((await call()).statusCode).toBe(403);
                }

                expect(f.creator.execute).not.toHaveBeenCalled();
                expect(f.adder.execute).not.toHaveBeenCalled();
                expect(f.retirer.execute).not.toHaveBeenCalled();
                expect(f.reader.listCustomerPrincipals).not.toHaveBeenCalled();
                expect(f.reader.getPrincipal).not.toHaveBeenCalled();
                expect(f.reader.listBindings).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }
        });

        it('answers 503 without detail on failure or when a write use case is not configured, keeping reads available', async () => {
            const f = await fixture();

            try {
                f.creator.execute.mockImplementationOnce(() => {
                    throw new Error('database detail');
                });
                const outage = await f.post('/operator/customers/1000000001/machine-principals', IDENTITY);

                expect(outage.statusCode).toBe(503);
                expect(outage.body).not.toContain('database');
                expect(outage.headers['cache-control']).toContain('no-store');

                f.reader.getPrincipal.mockImplementationOnce(() => {
                    throw new Error('database detail');
                });
                const readOutage = await f.get(`/operator/machine-principals/${PRINCIPAL_ID}`);

                expect(readOutage.statusCode).toBe(503);
                expect(readOutage.body).not.toContain('database');
            } finally {
                await f.close();
            }

            const unconfigured = await fixture({ creator: null, adder: null, retirer: null });

            try {
                expect((await unconfigured.post('/operator/customers/1000000001/machine-principals', IDENTITY)).statusCode).toBe(
                    503
                );
                expect(
                    (await unconfigured.post(`/operator/machine-principals/${PRINCIPAL_ID}/bindings`, IDENTITY)).statusCode
                ).toBe(503);
                expect(
                    (await unconfigured.send('DELETE', `/operator/machine-principals/${PRINCIPAL_ID}/bindings/${BINDING_ID}`))
                        .statusCode
                ).toBe(503);
                expect((await unconfigured.get(`/operator/machine-principals/${PRINCIPAL_ID}`)).statusCode).toBe(200);
            } finally {
                await unconfigured.close();
            }
        });
    });
});

type Overrides = Partial<{ creator: unknown; adder: unknown; retirer: unknown; principalRetirer: unknown }>;

const fixture = async (overrides: Overrides = {}) => {
    const authorizer = {
        execute: vi.fn(async (): Promise<unknown> => ({ status: 'allowed', principal: OPERATOR })),
    };
    const creator = {
        execute: vi.fn((_command: unknown): unknown => ({
            status: 'completed',
            value: { servicePrincipalId: PRINCIPAL_ID, bindingId: BINDING_ID },
        })),
    };
    const adder = {
        execute: vi.fn((_command: unknown): unknown => ({
            status: 'completed',
            value: { servicePrincipalId: PRINCIPAL_ID, bindingId: BINDING_ID },
        })),
    };
    const retirer = {
        execute: vi.fn((_command: unknown): unknown => ({
            status: 'completed',
            value: { servicePrincipalId: PRINCIPAL_ID, bindingId: BINDING_ID, retired: true },
        })),
    };
    const principalRetirer = {
        execute: vi.fn((_command: unknown): unknown => ({
            status: 'completed',
            value: { servicePrincipalId: PRINCIPAL_ID, retired: true, retiredBindingCount: 1 },
        })),
    };
    const reader = {
        listCustomerPrincipals: vi.fn((_customerId: string, _page: unknown): unknown => PAGE),
        getPrincipal: vi.fn((_id: string): unknown => ({ servicePrincipalId: PRINCIPAL_ID })),
        listBindings: vi.fn((_id: string, _page: unknown): unknown => PAGE),
    };
    const testingModule = await Test.createTestingModule({
        controllers: [OperatorMachinePrincipalController],
        providers: [
            { provide: IAM_DI_TOKENS.PLATFORM_OPERATOR_AUTHORIZER, useValue: authorizer },
            { provide: IAM_DI_TOKENS.MACHINE_PRINCIPAL_CREATOR, useValue: 'creator' in overrides ? overrides.creator : creator },
            { provide: IAM_DI_TOKENS.MACHINE_BINDING_ADDER, useValue: 'adder' in overrides ? overrides.adder : adder },
            { provide: IAM_DI_TOKENS.MACHINE_BINDING_RETIRER, useValue: 'retirer' in overrides ? overrides.retirer : retirer },
            {
                provide: IAM_DI_TOKENS.MACHINE_PRINCIPAL_RETIRER,
                useValue: 'principalRetirer' in overrides ? overrides.principalRetirer : principalRetirer,
            },
            { provide: IAM_DI_TOKENS.MACHINE_PRINCIPAL_READER, useValue: reader },
        ],
    }).compile();
    const nest = testingModule.createNestApplication(new FastifyAdapter());
    await nest.init();
    const app = nest.getHttpAdapter().getInstance();

    return {
        app,
        authorizer,
        creator,
        adder,
        retirer,
        principalRetirer,
        reader,
        close: () => nest.close(),
        post: (url: string, body: unknown, headers: Record<string, string> = JSON_HEADERS) =>
            app.inject({ method: 'POST', url, headers, payload: body as never }),
        send: (method: 'DELETE', url: string, headers: Record<string, string> = BEARER) => app.inject({ method, url, headers }),
        get: (url: string, headers: Record<string, string> = BEARER) => app.inject({ method: 'GET', url, headers }),
    };
};
