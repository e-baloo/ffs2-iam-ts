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
import { OperatorController } from './OperatorController';

const BEARER = { authorization: 'Bearer header.payload.signature' };
const JSON_HEADERS = { ...BEARER, 'content-type': 'application/json' };
const OPERATOR = Object.freeze({ userId: 'operator-1', sessionId: 'session-1', customerId: '1000000009' });

describe('OperatorController', () => {
    describe('guard', () => {
        it('requires strictly fresh proof on every route and passes the authenticated principal to the use case', async () => {
            const f = await fixture();

            try {
                expect((await f.status('user-a', { status: 'suspended' })).statusCode).toBe(204);
                expect(f.authorizer.execute).toHaveBeenLastCalledWith({
                    accessToken: 'header.payload.signature',
                    requireRecentProof: true,
                });

                expect((await f.provision('1000000001', 'user-a')).statusCode).toBe(201);
                expect(f.authorizer.execute).toHaveBeenLastCalledWith({
                    accessToken: 'header.payload.signature',
                    requireRecentProof: true,
                });
                expect(f.statuses.suspendUser).toHaveBeenCalledExactlyOnceWith({
                    userId: 'user-a',
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
                expect(f.provisioner.provision).toHaveBeenCalledExactlyOnceWith({
                    customerId: '1000000001',
                    userId: 'user-a',
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
            } finally {
                await f.close();
            }
        });

        it('answers 401, a generic 404 for a non-operator, a specific 403 only for stale proof, and fails closed', async () => {
            const f = await fixture();

            try {
                const calls = [
                    () => f.status('user-a', { status: 'suspended' }, {}),
                    () => f.status('user-a', { status: 'suspended' }),
                    () => f.provision('1000000001', 'user-a', {}),
                    () => f.provision('1000000001', 'user-a'),
                ];

                for (const call of calls.filter((_, index) => index % 2 === 0)) {
                    const anonymous = await call();

                    expect(anonymous.statusCode).toBe(401);
                    expect(anonymous.headers['www-authenticate']).toBe('Bearer');
                }

                for (const call of calls.filter((_, index) => index % 2 === 1)) {
                    f.authorizer.execute.mockResolvedValueOnce({ status: 'unauthenticated' });
                    expect((await call()).statusCode).toBe(401);

                    f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'not-operator' });
                    const hidden = await call();

                    expect(hidden.statusCode).toBe(404);
                    expect(hidden.json()).toEqual({ error: 'not-found' });

                    f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'recent-proof-required' });
                    const stale = await call();

                    expect(stale.statusCode).toBe(403);
                    expect(stale.json()).toEqual({ error: 'recent-proof-required' });

                    f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'invalid-request' });
                    expect((await call()).statusCode).toBe(403);

                    f.authorizer.execute.mockRejectedValueOnce(new Error('database detail'));
                    const outage = await call();

                    expect(outage.statusCode).toBe(503);
                    expect(outage.body).not.toContain('database');
                }

                expect(f.statuses.suspendUser).not.toHaveBeenCalled();
                expect(f.provisioner.provision).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }
        });

        it('is unavailable (503) without a configured authorizer, and never reaches a use case', async () => {
            const f = await fixture({ authorizer: null });

            try {
                expect((await f.status('user-a', { status: 'suspended' })).statusCode).toBe(503);
                expect((await f.provision('1000000001', 'user-a')).statusCode).toBe(503);
                expect(f.statuses.suspendUser).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }
        });

        it('sets no-store headers on every answer', async () => {
            const f = await fixture();

            try {
                for (const response of [await f.status('user-a', { status: 'suspended' }), await f.status('user-a', { status: 'suspended' }, {})]) {
                    expect(response.headers['cache-control']).toContain('no-store');
                    expect(response.headers['x-content-type-options']).toBe('nosniff');
                }
            } finally {
                await f.close();
            }
        });
    });

    describe('PUT /operator/users/{userId}/status', () => {
        it('suspends and reactivates with 204, the status coming only from the body', async () => {
            const f = await fixture();

            try {
                expect((await f.status('user-a', { status: 'suspended' })).statusCode).toBe(204);
                expect((await f.status('user-a', { status: 'active' })).statusCode).toBe(204);
                expect(f.statuses.suspendUser).toHaveBeenCalledOnce();
                expect(f.statuses.reactivateUser).toHaveBeenCalledOnce();
            } finally {
                await f.close();
            }
        });

        it('rejects anything but exactly {status}, a wrong media type and a missing body before any change', async () => {
            const f = await fixture();

            try {
                for (const body of [{}, { status: 'deleted' }, { status: 'active', extra: 1 }, { status: 1 }, []]) {
                    const response = await f.status('user-a', body);

                    expect(response.statusCode, JSON.stringify(body)).toBe(400);
                    expect(response.json()).toEqual({ error: 'invalid-request' });
                }

                expect(
                    (await f.app.inject({ method: 'PUT', url: '/operator/users/user-a/status', headers: { ...BEARER, 'content-type': 'text/plain' }, payload: 'suspended' })).statusCode
                ).toBe(415);
                expect(f.statuses.suspendUser).not.toHaveBeenCalled();
                expect(f.statuses.reactivateUser).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }
        });

        it('maps outcomes: 409 for last operator and deleted User, 403 for a lost authority, one 404 otherwise', async () => {
            const f = await fixture();

            try {
                const denied = (reasonCode: string) => ({ status: 'denied', reasonCode, auditPersisted: true });

                f.statuses.suspendUser.mockReturnValueOnce(denied('last-platform-operator'));
                const last = await f.status('user-a', { status: 'suspended' });
                expect([last.statusCode, last.json()]).toEqual([409, { error: 'last-platform-operator' }]);

                f.statuses.suspendUser.mockReturnValueOnce(denied('user-unavailable'));
                const deleted = await f.status('user-a', { status: 'suspended' });
                expect([deleted.statusCode, deleted.json()]).toEqual([409, { error: 'user-unavailable' }]);

                f.statuses.suspendUser.mockReturnValueOnce(denied('actor-not-authorized'));
                const lost = await f.status('user-a', { status: 'suspended' });
                expect([lost.statusCode, lost.json()]).toEqual([403, { error: 'forbidden' }]);

                for (const reason of ['user-not-found', 'invalid-command']) {
                    f.statuses.reactivateUser.mockReturnValueOnce(denied(reason));
                    const missing = await f.status('user-a', { status: 'active' });
                    expect([missing.statusCode, missing.json()]).toEqual([404, { error: 'not-found' }]);
                }
            } finally {
                await f.close();
            }
        });

        it('answers 404 for a malformed User id without calling the use case, and 503 on failure or when unconfigured', async () => {
            const f = await fixture();

            try {
                for (const id of ['%20', 'a%2Fb', '-leading', 'semi%3Bcolon']) {
                    expect((await f.status(id, { status: 'suspended' })).statusCode, id).toBe(404);
                }

                expect(f.statuses.suspendUser).not.toHaveBeenCalled();

                f.statuses.suspendUser.mockImplementationOnce(() => {
                    throw new Error('database detail');
                });
                const outage = await f.status('user-a', { status: 'suspended' });

                expect(outage.statusCode).toBe(503);
                expect(outage.body).not.toContain('database');
            } finally {
                await f.close();
            }

            const unconfigured = await fixture({ statuses: null });

            try {
                expect((await unconfigured.status('user-a', { status: 'suspended' })).statusCode).toBe(503);
            } finally {
                await unconfigured.close();
            }
        });
    });

    describe('POST /operator/customers/{customerId}/administrators/{userId}', () => {
        it('answers 201 with the role id, the User id and whether the role was created', async () => {
            const f = await fixture();

            try {
                const response = await f.provision('1000000001', 'user-a');

                expect(response.statusCode).toBe(201);
                expect(response.json()).toEqual({ role_id: 'role-1', user_id: 'user-a', role_created: true });
            } finally {
                await f.close();
            }
        });

        it('maps outcomes: 409 with the reason, 403 for a lost authority, one 404 otherwise', async () => {
            const f = await fixture();

            try {
                const denied = (reasonCode: string) => ({ status: 'denied', reasonCode, auditPersisted: true });

                for (const reason of ['assignment-already-exists', 'principal-unavailable', 'scope-unavailable', 'role-conflict']) {
                    f.provisioner.provision.mockReturnValueOnce(denied(reason));
                    const response = await f.provision('1000000001', 'user-a');

                    expect([response.statusCode, response.json()], reason).toEqual([409, { error: reason }]);
                }

                f.provisioner.provision.mockReturnValueOnce(denied('actor-not-authorized'));
                expect((await f.provision('1000000001', 'user-a')).statusCode).toBe(403);

                for (const reason of ['role-not-found', 'invalid-command']) {
                    f.provisioner.provision.mockReturnValueOnce(denied(reason));
                    expect((await f.provision('1000000001', 'user-a')).statusCode, reason).toBe(404);
                }
            } finally {
                await f.close();
            }
        });

        it('answers 404 for a malformed customer or User id without calling the use case, and 503 on failure or when unconfigured', async () => {
            const f = await fixture();

            try {
                for (const [customerId, userId] of [
                    ['1000000001', '%20'],
                    ['1000000001', 'a%2Fb'],
                    ['abc', 'user-a'],
                    ['100000000', 'user-a'],
                    ['10000000011', 'user-a'],
                    ['*', 'user-a'],
                ] as const) {
                    expect((await f.provision(customerId, userId)).statusCode, `${customerId}/${userId}`).toBe(404);
                }

                expect(f.provisioner.provision).not.toHaveBeenCalled();

                f.provisioner.provision.mockImplementationOnce(() => {
                    throw new Error('database detail');
                });
                const outage = await f.provision('1000000001', 'user-a');

                expect(outage.statusCode).toBe(503);
                expect(outage.body).not.toContain('database');
            } finally {
                await f.close();
            }

            const unconfigured = await fixture({ provisioner: null });

            try {
                expect((await unconfigured.provision('1000000001', 'user-a')).statusCode).toBe(503);
            } finally {
                await unconfigured.close();
            }
        });

        it('takes no customer from the request body or query: the path alone decides', async () => {
            const f = await fixture();

            try {
                await f.app.inject({
                    method: 'POST',
                    url: '/operator/customers/1000000001/administrators/user-a?customerId=1000000002',
                    headers: JSON_HEADERS,
                    payload: { customerId: '1000000003' },
                });

                expect(f.provisioner.provision).toHaveBeenCalledExactlyOnceWith(
                    expect.objectContaining({ customerId: '1000000001', userId: 'user-a' })
                );
            } finally {
                await f.close();
            }
        });
    });

    describe('operator binding routes (ADR-067)', () => {
        it('requires strictly fresh proof, passes the authenticated principal and the path User, and answers 204', async () => {
            const f = await fixture();

            try {
                expect((await f.grant('user-a')).statusCode).toBe(204);
                expect(f.authorizer.execute).toHaveBeenLastCalledWith({
                    accessToken: 'header.payload.signature',
                    requireRecentProof: true,
                });
                expect((await f.revoke('user-a')).statusCode).toBe(204);
                expect(f.authorizer.execute).toHaveBeenLastCalledWith({
                    accessToken: 'header.payload.signature',
                    requireRecentProof: true,
                });
                expect(f.operators.grantOperator).toHaveBeenCalledExactlyOnceWith({
                    userId: 'user-a',
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
                expect(f.operators.revokeOperator).toHaveBeenCalledExactlyOnceWith({
                    userId: 'user-a',
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
            } finally {
                await f.close();
            }
        });

        it('answers 401 and a generic 404 for a non-operator before any use case, on both routes', async () => {
            const f = await fixture();

            try {
                for (const call of [f.grant, f.revoke]) {
                    const anonymous = await call('user-a', {});

                    expect(anonymous.statusCode).toBe(401);
                    expect(anonymous.headers['www-authenticate']).toBe('Bearer');

                    f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'not-operator' });
                    expect((await call('user-a')).statusCode).toBe(404);

                    f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'recent-proof-required' });
                    expect((await call('user-a')).json()).toEqual({ error: 'recent-proof-required' });
                }

                expect(f.operators.grantOperator).not.toHaveBeenCalled();
                expect(f.operators.revokeOperator).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }
        });

        it('maps outcomes: 409 for last operator and unavailable User, 403 for a lost authority, one 404 otherwise', async () => {
            const f = await fixture();

            try {
                const deny = (reasonCode: string) => ({ status: 'denied', reasonCode, auditPersisted: true });

                f.operators.grantOperator.mockReturnValueOnce(deny('user-unavailable'));
                expect((await f.grant('user-a')).json()).toEqual({ error: 'user-unavailable' });
                f.operators.revokeOperator.mockReturnValueOnce(deny('last-platform-operator'));
                const last = await f.revoke('user-a');

                expect(last.statusCode).toBe(409);
                expect(last.json()).toEqual({ error: 'last-platform-operator' });

                f.operators.grantOperator.mockReturnValueOnce(deny('actor-not-authorized'));
                expect((await f.grant('user-a')).statusCode).toBe(403);
                f.operators.revokeOperator.mockReturnValueOnce(deny('actor-not-authorized'));
                expect((await f.revoke('user-a')).statusCode).toBe(403);

                for (const reasonCode of ['user-not-found', 'invalid-command']) {
                    f.operators.grantOperator.mockReturnValueOnce(deny(reasonCode));
                    const notFound = await f.grant('user-a');

                    expect(notFound.statusCode).toBe(404);
                    expect(notFound.json()).toEqual({ error: 'not-found' });
                }
            } finally {
                await f.close();
            }
        });

        it('answers 404 for a malformed User id without calling the use case, and 503 on failure or when unconfigured', async () => {
            const f = await fixture();

            try {
                for (const id of ['%20', 'a%2Fb', '-leading', 'semi%3Bcolon']) {
                    expect((await f.grant(id)).statusCode, id).toBe(404);
                    expect((await f.revoke(id)).statusCode, id).toBe(404);
                }

                expect(f.operators.grantOperator).not.toHaveBeenCalled();
                expect(f.operators.revokeOperator).not.toHaveBeenCalled();

                f.operators.revokeOperator.mockImplementationOnce(() => {
                    throw new Error('database detail');
                });
                const outage = await f.revoke('user-a');

                expect(outage.statusCode).toBe(503);
                expect(outage.body).not.toContain('database');
            } finally {
                await f.close();
            }

            const unconfigured = await fixture({ operators: null });

            try {
                expect((await unconfigured.grant('user-a')).statusCode).toBe(503);
                expect((await unconfigured.revoke('user-a')).statusCode).toBe(503);
            } finally {
                await unconfigured.close();
            }
        });
    });
});

type Overrides = Partial<{ authorizer: unknown; statuses: unknown; provisioner: unknown; operators: unknown }>;

const fixture = async (overrides: Overrides = {}) => {
    const authorizer = { execute: vi.fn(async (): Promise<unknown> => ({ status: 'allowed', principal: OPERATOR })) };
    const statuses = {
        suspendUser: vi.fn((_command: unknown): unknown => ({ status: 'completed', value: { userId: 'user-a', outcome: 'changed' } })),
        reactivateUser: vi.fn((_command: unknown): unknown => ({ status: 'completed', value: { userId: 'user-a', outcome: 'changed' } })),
    };
    const provisioner = {
        provision: vi.fn((_command: unknown): unknown => ({
            status: 'completed',
            value: { roleId: 'role-1', userId: 'user-a', roleCreated: true },
        })),
    };
    const operators = {
        grantOperator: vi.fn((_command: unknown): unknown => ({ status: 'completed', value: { userId: 'user-a', outcome: 'changed' } })),
        revokeOperator: vi.fn((_command: unknown): unknown => ({ status: 'completed', value: { userId: 'user-a', outcome: 'changed' } })),
    };
    const testingModule = await Test.createTestingModule({
        controllers: [OperatorController],
        providers: [
            { provide: IAM_DI_TOKENS.PLATFORM_OPERATOR_AUTHORIZER, useValue: 'authorizer' in overrides ? overrides.authorizer : authorizer },
            { provide: IAM_DI_TOKENS.USER_STATUS_MANAGER, useValue: 'statuses' in overrides ? overrides.statuses : statuses },
            { provide: IAM_DI_TOKENS.CUSTOMER_IAM_ADMIN_PROVISIONER, useValue: 'provisioner' in overrides ? overrides.provisioner : provisioner },
            { provide: IAM_DI_TOKENS.PLATFORM_OPERATOR_MANAGER, useValue: 'operators' in overrides ? overrides.operators : operators },
        ],
    }).compile();
    const nest = testingModule.createNestApplication(new FastifyAdapter());
    await nest.init();
    const app = nest.getHttpAdapter().getInstance();

    return {
        app,
        authorizer,
        statuses,
        provisioner,
        operators,
        close: () => nest.close(),
        status: (userId: string, body: unknown, headers: Record<string, string> = JSON_HEADERS) =>
            app.inject({ method: 'PUT', url: `/operator/users/${userId}/status`, headers, payload: body as never }),
        grant: (userId: string, headers: Record<string, string> = BEARER) =>
            app.inject({ method: 'PUT', url: `/operator/users/${userId}/operator-binding`, headers }),
        revoke: (userId: string, headers: Record<string, string> = BEARER) =>
            app.inject({ method: 'DELETE', url: `/operator/users/${userId}/operator-binding`, headers }),
        provision: (customerId: string, userId: string, headers: Record<string, string> = BEARER) =>
            app.inject({ method: 'POST', url: `/operator/customers/${customerId}/administrators/${userId}`, headers }),
    };
};
