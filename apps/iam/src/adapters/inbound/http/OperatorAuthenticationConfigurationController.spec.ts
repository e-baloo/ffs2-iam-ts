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
import { OperatorAuthenticationConfigurationController } from './OperatorAuthenticationConfigurationController';

const BEARER = { authorization: 'Bearer header.payload.signature' };
const JSON_HEADERS = { ...BEARER, 'content-type': 'application/json' };
const OPERATOR = Object.freeze({ userId: 'operator-1', sessionId: 'session-1', customerId: '1000000009' });
const CUSTOMER_ID = '1000000001';
const APPROVAL_URL = `/operator/customers/${CUSTOMER_ID}/oidc-connections/keycloak-human/approval`;
const POLICY_URL = `/operator/customers/${CUSTOMER_ID}/human-authentication-policy`;
const POLICY_BODY = { requiredAssuranceProfile: 'webauthn_uv_v1' };

describe('OperatorAuthenticationConfigurationController (ADR-087)', () => {
    it('approves and revokes the connection from the path alone, with the http origin and no body', async () => {
        const f = await fixture();

        try {
            const approved = await f.app.inject({ method: 'PUT', url: APPROVAL_URL, headers: BEARER });

            expect(approved.statusCode).toBe(204);
            expect(approved.body).toBe('');
            expect(f.manager.approveConnection).toHaveBeenCalledExactlyOnceWith({
                customerId: CUSTOMER_ID,
                connectionId: 'keycloak-human',
                authenticatedOperator: OPERATOR,
                origin: 'http',
            });
            expect(f.authorizer.execute).toHaveBeenLastCalledWith({
                accessToken: 'header.payload.signature',
                requireRecentProof: true,
            });

            const revoked = await f.app.inject({ method: 'DELETE', url: APPROVAL_URL, headers: BEARER });

            expect(revoked.statusCode).toBe(204);
            expect(f.manager.revokeConnection).toHaveBeenCalledExactlyOnceWith({
                customerId: CUSTOMER_ID,
                connectionId: 'keycloak-human',
                authenticatedOperator: OPERATOR,
                origin: 'http',
            });
        } finally {
            await f.close();
        }
    });

    it('activates the policy from the exact profile body and revokes it without one', async () => {
        const f = await fixture();

        try {
            const activated = await f.app.inject({ method: 'PUT', url: POLICY_URL, headers: JSON_HEADERS, payload: POLICY_BODY });

            expect(activated.statusCode).toBe(204);
            expect(f.manager.activateAssurancePolicy).toHaveBeenCalledExactlyOnceWith({
                customerId: CUSTOMER_ID,
                requiredAssuranceProfile: 'webauthn_uv_v1',
                authenticatedOperator: OPERATOR,
                origin: 'http',
            });

            const revoked = await f.app.inject({ method: 'DELETE', url: POLICY_URL, headers: BEARER });

            expect(revoked.statusCode).toBe(204);
            expect(f.manager.revokeAssurancePolicy).toHaveBeenCalledExactlyOnceWith({
                customerId: CUSTOMER_ID,
                requiredAssuranceProfile: 'webauthn_uv_v1',
                authenticatedOperator: OPERATOR,
                origin: 'http',
            });
        } finally {
            await f.close();
        }
    });

    it('rejects a wrong policy body, content type or customer id before any use case runs', async () => {
        const f = await fixture();

        try {
            for (const body of [{}, { requiredAssuranceProfile: 'webauthn' }, { requiredAssuranceProfile: 1 }, { ...POLICY_BODY, extra: 1 }, []]) {
                const response = await f.app.inject({ method: 'PUT', url: POLICY_URL, headers: JSON_HEADERS, payload: body as never });

                expect(response.statusCode, JSON.stringify(body)).toBe(400);
                expect(HttpErrorBodySchema.safeParse(response.json()).success).toBe(true);
            }

            expect(
                (await f.app.inject({ method: 'PUT', url: POLICY_URL, headers: { ...BEARER, 'content-type': 'text/plain' }, payload: 'x' }))
                    .statusCode
            ).toBe(415);

            for (const [method, url] of [
                ['PUT', '/operator/customers/abc/oidc-connections/keycloak-human/approval'],
                ['DELETE', '/operator/customers/abc/oidc-connections/keycloak-human/approval'],
                ['DELETE', '/operator/customers/abc/human-authentication-policy'],
            ] as const) {
                expect((await f.app.inject({ method, url, headers: BEARER })).statusCode, url).toBe(404);
            }

            expect(
                (await f.app.inject({ method: 'PUT', url: '/operator/customers/abc/human-authentication-policy', headers: JSON_HEADERS, payload: POLICY_BODY }))
                    .statusCode
            ).toBe(404);

            for (const mock of Object.values(f.manager)) {
                expect(mock).not.toHaveBeenCalled();
            }
        } finally {
            await f.close();
        }
    });

    it('maps every refusal to a status without echoing any attempted value', async () => {
        const f = await fixture();
        const table = [
            ['actor-not-authorized', 403, 'forbidden'],
            ['invalid-command', 400, 'invalid-request'],
            ['customer-unavailable', 404, 'not-found'],
            ['connection-not-configured', 404, 'not-found'],
        ] as const;

        try {
            for (const [reasonCode, statusCode, error] of table) {
                f.manager.approveConnection.mockReturnValueOnce({ status: 'denied', reasonCode, auditPersisted: true });

                const response = await f.app.inject({ method: 'PUT', url: APPROVAL_URL, headers: BEARER });

                expect(response.statusCode, reasonCode).toBe(statusCode);
                expect(response.json()).toEqual({ error });
                expect(response.body).not.toContain('keycloak-human');
            }
        } finally {
            await f.close();
        }
    });

    it('answers 401, a generic 404 for a non-operator and 403 for stale proof before any use case runs', async () => {
        const f = await fixture();
        const calls = [
            (headers: Record<string, string> = BEARER) => f.app.inject({ method: 'PUT', url: APPROVAL_URL, headers }),
            (headers: Record<string, string> = BEARER) => f.app.inject({ method: 'DELETE', url: APPROVAL_URL, headers }),
            (headers: Record<string, string> = JSON_HEADERS) => f.app.inject({ method: 'PUT', url: POLICY_URL, headers, payload: POLICY_BODY }),
            (headers: Record<string, string> = BEARER) => f.app.inject({ method: 'DELETE', url: POLICY_URL, headers }),
        ];

        try {
            for (const call of calls) {
                expect((await call({ accept: 'application/json' })).statusCode).toBe(401);
                f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'not-operator' });
                expect((await call()).statusCode).toBe(404);
                f.authorizer.execute.mockRejectedValueOnce(new Error('database detail'));

                const outage = await call();

                expect(outage.statusCode).toBe(503);
                expect(outage.body).not.toContain('database');
                f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'recent-proof-required' });
                expect((await call()).statusCode).toBe(403);
            }

            for (const mock of Object.values(f.manager)) {
                expect(mock).not.toHaveBeenCalled();
            }
        } finally {
            await f.close();
        }
    });

    it('answers 503 without detail when the use case fails or is not configured', async () => {
        const f = await fixture();

        try {
            f.manager.approveConnection.mockImplementationOnce(() => {
                throw new Error('storage failure with secret detail');
            });

            const failed = await f.app.inject({ method: 'PUT', url: APPROVAL_URL, headers: BEARER });

            expect(failed.statusCode).toBe(503);
            expect(failed.body).not.toContain('secret detail');
        } finally {
            await f.close();
        }

        const unconfigured = await fixture(null);

        try {
            expect((await unconfigured.app.inject({ method: 'PUT', url: APPROVAL_URL, headers: BEARER })).statusCode).toBe(503);
            expect((await unconfigured.app.inject({ method: 'DELETE', url: POLICY_URL, headers: BEARER })).statusCode).toBe(503);
        } finally {
            await unconfigured.close();
        }
    });
});

const fixture = async (override?: null) => {
    const authorizer = {
        execute: vi.fn(async (): Promise<unknown> => ({ status: 'allowed', principal: OPERATOR })),
    };
    const completed = () => vi.fn((_command: unknown): unknown => ({ status: 'completed', value: { customerId: CUSTOMER_ID, changed: true } }));
    const manager = {
        approveConnection: completed(),
        revokeConnection: completed(),
        activateAssurancePolicy: completed(),
        revokeAssurancePolicy: completed(),
    };
    const testingModule = await Test.createTestingModule({
        controllers: [OperatorAuthenticationConfigurationController],
        providers: [
            { provide: IAM_DI_TOKENS.PLATFORM_OPERATOR_AUTHORIZER, useValue: authorizer },
            { provide: IAM_DI_TOKENS.AUTHENTICATION_CONFIGURATION_MANAGER, useValue: override === null ? null : manager },
        ],
    }).compile();
    const nest = testingModule.createNestApplication(new FastifyAdapter());
    await nest.init();

    return { app: nest.getHttpAdapter().getInstance(), authorizer, manager, close: () => nest.close() };
};
