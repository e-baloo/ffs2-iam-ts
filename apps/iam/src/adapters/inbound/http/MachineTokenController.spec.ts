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
import { Readable } from 'node:stream';
import { FastifyAdapter } from '@nestjs/platform-fastify';
import { Test } from '@nestjs/testing';
import { describe, expect, it, vi } from 'vitest';
import type { IssueMachineAccessTokenResult, IssueMachineAccessTokenService } from '../../../application/machines/IssueMachineAccessTokenService';
import type { MachineTokenIssuanceDenialRecorderPort } from '../../../application/machines/RecordMachineTokenIssuanceDenialService';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { MachineTokenController } from './MachineTokenController';

const SECRET = 'synthetic-only/secret+value';
const FORM = 'application/x-www-form-urlencoded';
const BASIC = `Basic ${Buffer.from(`orders%20worker:${encodeURIComponent(SECRET)}`).toString('base64')}`;
const GOOD_BODY = 'grant_type=client_credentials&resource=https%3A%2F%2Fapi.example.test%2Forders&scope=orders%3Aorder.read+orders%3Aorder.write';
const ISSUED: IssueMachineAccessTokenResult = {
    status: 'issued',
    accessToken: 'signed-iam-machine-token',
    tokenType: 'Bearer',
    expiresIn: 300,
};

describe('MachineTokenController', () => {
    it('issues a no-store bearer token from Basic credentials and a strict form', async () => {
        const { app, execute, denials } = await createApp(ISSUED);

        try {
            const response = await post(app, GOOD_BODY, { authorization: BASIC });

            expect(response.statusCode).toBe(200);
            expect(response.json()).toEqual({ access_token: 'signed-iam-machine-token', token_type: 'Bearer', expires_in: 300 });
            expect(response.headers['cache-control']).toBe('no-store');
            expect(response.headers.pragma).toBe('no-cache');
            // The identifier and secret are form-decoded from the Basic header (RFC 6749 §2.3.1).
            expect(execute).toHaveBeenCalledWith({
                credentials: { clientIdentifier: 'orders worker', clientSecret: SECRET },
                resource: 'https://api.example.test/orders',
                scope: 'orders:order.read orders:order.write',
            });
            expect(denials.record).not.toHaveBeenCalled();
        } finally {
            await app.close();
        }
    });

    it('maps service refusals to RFC 6749 errors with an error code only', async () => {
        const cases: Array<[IssueMachineAccessTokenResult, number, string]> = [
            [{ status: 'rejected', error: 'invalid_request' }, 400, 'invalid_request'],
            [{ status: 'rejected', error: 'invalid_scope' }, 400, 'invalid_scope'],
            [{ status: 'rejected', error: 'invalid_target' }, 400, 'invalid_target'],
            [{ status: 'rejected', error: 'invalid_client' }, 401, 'invalid_client'],
            [{ status: 'temporarily-unavailable' }, 503, 'temporarily_unavailable'],
        ];

        for (const [result, status, error] of cases) {
            const { app } = await createApp(result);

            try {
                const response = await post(app, GOOD_BODY, { authorization: BASIC });

                expect(response.statusCode).toBe(status);
                expect(response.json()).toEqual({ error });
                expect(response.headers['cache-control']).toBe('no-store');
                expect(response.headers.pragma).toBe('no-cache');
                expect(response.headers['www-authenticate'] !== undefined).toBe(status === 401);
                expect(response.headers['retry-after'] !== undefined).toBe(status === 503);
                expect(response.body).not.toContain(SECRET);
            } finally {
                await app.close();
            }
        }
    });

    it('challenges with Basic when the client credentials are missing or malformed, and records the refusal', async () => {
        const { app, execute, denials } = await createApp(ISSUED);

        try {
            for (const authorization of [
                undefined,
                'Bearer abc',
                'Basic',
                'Basic !!!',
                `Basic ${Buffer.from('no-separator').toString('base64')}`,
                `Basic ${Buffer.from(':empty-id').toString('base64')}`,
                `Basic ${Buffer.from('id:%E0%A4%A').toString('base64')}`,
                `Basic ${'A'.repeat(4000)}`,
            ]) {
                const response = await post(app, GOOD_BODY, authorization === undefined ? {} : { authorization });

                expect(response.statusCode, String(authorization)).toBe(401);
                expect(response.json()).toEqual({ error: 'invalid_client' });
                expect(response.headers['www-authenticate']).toMatch(/^Basic realm="iam-token"/);
                expect(response.headers['cache-control']).toBe('no-store');
            }

            expect(execute).not.toHaveBeenCalled();
            expect(denials.record).toHaveBeenCalledTimes(8);
            expect(denials.record).toHaveBeenCalledWith('invalid-client');
        } finally {
            await app.close();
        }
    });

    it('refuses every malformed form as invalid_request before any credential is read', async () => {
        const { app, execute, denials } = await createApp(ISSUED);

        try {
            const bodies = [
                '',
                'grant_type=client_credentials',
                'grant_type=client_credentials&resource=r',
                'grant_type=client_credentials&scope=s',
                `${GOOD_BODY}&grant_type=client_credentials`,
                `${GOOD_BODY}&resource=https%3A%2F%2Fother.example.test`,
                `${GOOD_BODY}&client_secret=leak`,
                `${GOOD_BODY}&client_id=leak`,
                `${GOOD_BODY}&extra=1`,
                'grant_type=&resource=r&scope=s',
                'grant_type=client_credentials&resource=r&scope=',
                '%00=1',
            ];

            for (const body of bodies) {
                const response = await post(app, body, { authorization: BASIC });

                expect(response.statusCode, body).toBe(400);
                expect(response.json(), body).toEqual({ error: 'invalid_request' });
                expect(response.headers['cache-control']).toBe('no-store');
            }

            const json = await app.inject({
                method: 'POST',
                url: '/oauth2/token',
                headers: { 'content-type': 'application/json', authorization: BASIC },
                payload: { grant_type: 'client_credentials', resource: 'r', scope: 's' },
            });

            expect(json.statusCode).toBe(400);
            expect(json.json()).toEqual({ error: 'invalid_request' });

            // Any other media type gets the OAuth answer too, not the framework's 415.
            for (const type of ['application/xml', 'multipart/form-data', 'application/octet-stream', 'text/plain']) {
                const other = await app.inject({
                    method: 'POST',
                    url: '/oauth2/token',
                    headers: { 'content-type': type, authorization: BASIC },
                    payload: 'x',
                });

                expect(other.statusCode, type).toBe(400);
                expect(other.json(), type).toEqual({ error: 'invalid_request' });
                expect(other.headers['cache-control'], type).toBe('no-store');
            }

            expect(execute).not.toHaveBeenCalled();
            expect(denials.record).toHaveBeenCalledTimes(bodies.length + 5);
            expect(denials.record).toHaveBeenCalledWith('invalid-request');
        } finally {
            await app.close();
        }
    });

    it('answers unsupported_grant_type for another grant, without auditing it', async () => {
        const { app, execute, denials } = await createApp(ISSUED);

        try {
            for (const grant of ['password', 'authorization_code', 'refresh_token', 'Client_Credentials']) {
                const response = await post(app, `grant_type=${grant}&resource=r&scope=s`, { authorization: BASIC });

                expect(response.statusCode, grant).toBe(400);
                expect(response.json()).toEqual({ error: 'unsupported_grant_type' });
            }

            const alone = await post(app, 'grant_type=password', {});

            expect(alone.json()).toEqual({ error: 'unsupported_grant_type' });
            expect(execute).not.toHaveBeenCalled();
            expect(denials.record).not.toHaveBeenCalled();
        } finally {
            await app.close();
        }
    });

    it('bounds the body to 4 KiB, declared or streamed', async () => {
        const { app, execute, denials } = await createApp(ISSUED);

        try {
            const response = await post(app, `${GOOD_BODY}&padding=${'a'.repeat(5000)}`, { authorization: BASIC });

            expect(response.statusCode).toBe(400);
            expect(response.json()).toEqual({ error: 'invalid_request' });
            expect(response.headers['cache-control']).toBe('no-store');
            expect(denials.record).toHaveBeenCalledWith('invalid-request');

            // No Content-Length: the stream itself is cut off at the bound.
            const streamed = await app.inject({
                method: 'POST',
                url: '/oauth2/token',
                headers: { 'content-type': FORM, authorization: BASIC },
                payload: Readable.from([Buffer.from(GOOD_BODY), Buffer.from(`&padding=${'a'.repeat(5000)}`)]),
            });

            expect(streamed.statusCode).toBe(400);
            expect(execute).not.toHaveBeenCalled();

            const inside = await post(app, `${GOOD_BODY}&padding=${'a'.repeat(3000)}`, { authorization: BASIC });

            // Within the bound the unknown parameter is still refused by the strict shape.
            expect(inside.statusCode).toBe(400);
            expect(execute).not.toHaveBeenCalled();
        } finally {
            await app.close();
        }
    });

    it('answers a no-store 503 temporarily_unavailable when the flow is not configured', async () => {
        const { app } = await createApp(null);

        try {
            const response = await post(app, GOOD_BODY, { authorization: BASIC });

            expect(response.statusCode).toBe(503);
            expect(response.json()).toEqual({ error: 'temporarily_unavailable' });
            expect(response.headers['retry-after']).toBe('30');
            expect(response.headers['cache-control']).toBe('no-store');
        } finally {
            await app.close();
        }
    });

    it('serves only POST and leaves other paths untouched by the body bound', async () => {
        const { app } = await createApp(ISSUED);

        try {
            expect((await app.inject({ method: 'GET', url: '/oauth2/token' })).statusCode).toBe(404);
        } finally {
            await app.close();
        }
    });
});

const post = (
    app: Awaited<ReturnType<typeof createApp>>['app'],
    payload: string,
    headers: Record<string, string>
) => app.inject({ method: 'POST', url: '/oauth2/token', headers: { 'content-type': FORM, ...headers }, payload });

const createApp = async (result: IssueMachineAccessTokenResult | null) => {
    const execute = vi.fn(async () => result as IssueMachineAccessTokenResult);
    const denials = { record: vi.fn() } satisfies MachineTokenIssuanceDenialRecorderPort;
    const testingModule = await Test.createTestingModule({
        controllers: [MachineTokenController],
        providers: [
            {
                provide: IAM_DI_TOKENS.MACHINE_TOKEN_ISSUANCE_FLOW,
                useValue: result === null ? null : ({ execute } as unknown as IssueMachineAccessTokenService),
            },
            { provide: IAM_DI_TOKENS.MACHINE_TOKEN_DENIAL_RECORDER, useValue: denials },
        ],
    }).compile();
    const nest = testingModule.createNestApplication(new FastifyAdapter());
    await nest.init();
    const app = nest.getHttpAdapter().getInstance();
    await app.ready();

    return { app, execute, denials };
};
