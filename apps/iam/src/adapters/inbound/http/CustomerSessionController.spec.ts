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
import { Test } from '@nestjs/testing';
import { FastifyAdapter } from '@nestjs/platform-fastify';
import { describe, expect, it, vi } from 'vitest';
import { COMMON_DI_TOKENS, IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { LogoutCustomerSessionService } from '../../../application/sessions/LogoutCustomerSessionService';
import type { HumanHttpConfiguration } from '../../outbound/config/HumanHttpConfiguration';
import { CustomerSessionController } from './CustomerSessionController';
import { SessionTokensSchema } from '../../../contracts/http/CommonHttpContract';
import { SwitchCustomerResponseSchema } from '../../../contracts/http/SessionHttpContract';

const ORIGIN = 'https://iam.example.test';
const CONFIGURATION: HumanHttpConfiguration = Object.freeze({
    publicOrigin: ORIGIN,
    selectionPath: '/select-customer',
    signedInPath: '/',
});
const NOW_MS = 1_000_000;
const REFRESH = 'R'.repeat(43);
const NEXT_REFRESH = 'N'.repeat(43);
const ACCESS_TOKEN = 'header.payload.signature';
const NEW_ACCESS_TOKEN = 'new.access.token';
const JSON_HEADERS = { origin: ORIGIN, 'content-type': 'application/json' };
const BEARER = { authorization: `Bearer ${ACCESS_TOKEN}` };
const REFRESH_COOKIE_HEADER = { cookie: `__Host-iam_refresh=${REFRESH}` };
const EXPIRED_REFRESH_COOKIE = '__Host-iam_refresh=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict';
const NEW_REFRESH_COOKIE = `__Host-iam_refresh=${NEXT_REFRESH}; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Strict`;

describe('CustomerSessionController refresh', () => {
    it('rotates with the cookie only, returning the new access token in the body and the new credential in the cookie', async () => {
        const services = createServices();
        const app = await createApp(services);

        try {
            const response = await post(app, '/auth/refresh', { ...JSON_HEADERS, ...REFRESH_COOKIE_HEADER }, {});

            expect(response.statusCode).toBe(200);
            expect(SessionTokensSchema.safeParse(response.json()).success).toBe(true);
            expect(response.json()).toEqual({ accessToken: NEW_ACCESS_TOKEN, accessTokenExpiresAtMs: NOW_MS + 60_000 });
            expect(response.body).not.toContain(NEXT_REFRESH);
            expect(setCookies(response)).toEqual([NEW_REFRESH_COOKIE]);
            expect(response.headers['cache-control']).toContain('no-store');
            expect(services.refresher.execute).toHaveBeenCalledExactlyOnceWith({
                refreshCredential: REFRESH,
                auditContext: { origin: 'http' },
            });
        } finally {
            await app.close();
        }
    });

    it('requires the exact Origin and a JSON object body before reading the cookie or calling the service', async () => {
        const services = createServices();
        const app = await createApp(services);

        try {
            const headers = REFRESH_COOKIE_HEADER;

            expect((await post(app, '/auth/refresh', { ...headers, 'content-type': 'application/json' }, {})).statusCode).toBe(403);
            expect((await post(app, '/auth/refresh', { ...headers, ...JSON_HEADERS, origin: 'https://evil.example' }, {})).statusCode).toBe(403);
            expect((await post(app, '/auth/refresh', { ...headers, origin: ORIGIN, 'content-type': 'text/plain' }, 'x')).statusCode).toBe(415);
            expect((await post(app, '/auth/refresh', { ...headers, ...JSON_HEADERS }, { extra: true })).statusCode).toBe(400);
            expect((await post(app, '/auth/refresh', { ...headers, ...JSON_HEADERS }, [])).statusCode).toBe(400);
            expect((await post(app, '/auth/refresh', JSON_HEADERS, {})).statusCode).toBe(401);
            expect(
                (await post(app, '/auth/refresh', { ...JSON_HEADERS, cookie: `${REFRESH_COOKIE_HEADER.cookie}; ${REFRESH_COOKIE_HEADER.cookie}` }, {}))
                    .statusCode
            ).toBe(401);
            expect((await post(app, '/auth/refresh', { ...JSON_HEADERS, cookie: '__Host-iam_refresh=short' }, {})).statusCode).toBe(401);
            expect(services.refresher.execute).not.toHaveBeenCalled();
        } finally {
            await app.close();
        }
    });

    it('answers a generic 401 without touching cookies when the credential is unavailable, and 503 on failure', async () => {
        const services = createServices();
        const app = await createApp(services);

        try {
            services.refresher.execute.mockResolvedValueOnce({
                status: 'denied',
                reasonCode: 'refresh-credential-unavailable',
                auditPersisted: true,
            });
            const denied = await post(app, '/auth/refresh', { ...JSON_HEADERS, ...REFRESH_COOKIE_HEADER }, {});

            expect(denied.statusCode).toBe(401);
            expect(denied.json()).toEqual({ error: 'refresh-unavailable' });
            expect(setCookies(denied)).toEqual([]);

            services.refresher.execute.mockRejectedValueOnce(new Error('database detail'));
            const outage = await post(app, '/auth/refresh', { ...JSON_HEADERS, ...REFRESH_COOKIE_HEADER }, {});

            expect(outage.statusCode).toBe(503);
            expect(outage.body).not.toContain('database');
        } finally {
            await app.close();
        }
    });

    it('refuses to set a cookie from an unusable credential', async () => {
        const services = createServices();
        services.refresher.execute.mockResolvedValueOnce(rotated({ refreshCredential: 'bad; Domain=evil' }));
        const app = await createApp(services);

        try {
            const response = await post(app, '/auth/refresh', { ...JSON_HEADERS, ...REFRESH_COOKIE_HEADER }, {});

            expect(response.statusCode).toBe(503);
            expect(JSON.stringify(response.headers)).not.toContain('evil');
            expect(response.body).not.toContain(NEW_ACCESS_TOKEN);
        } finally {
            await app.close();
        }
    });
});

describe('CustomerSessionController logout', () => {
    it('revokes with the Bearer token and always forgets the refresh cookie', async () => {
        const services = createServices();
        const app = await createApp(services);

        try {
            const response = await post(app, '/auth/logout', { ...JSON_HEADERS, ...BEARER }, {});

            expect(response.statusCode).toBe(204);
            expect(response.body).toBe('');
            expect(setCookies(response)).toEqual([EXPIRED_REFRESH_COOKIE]);
            expect(services.logout.execute).toHaveBeenCalledExactlyOnceWith({
                accessToken: ACCESS_TOKEN,
                auditContext: { origin: 'http' },
            });

            services.logout.execute.mockResolvedValueOnce({ status: 'denied', reasonCode: 'session-not-found', auditPersisted: true });
            const denied = await post(app, '/auth/logout', { ...JSON_HEADERS, ...BEARER }, {});

            expect(denied.statusCode).toBe(401);
            expect(denied.headers['www-authenticate']).toBe('Bearer');
            expect(denied.json()).toEqual({ error: 'unauthenticated' });
            expect(setCookies(denied)).toEqual([EXPIRED_REFRESH_COOKIE]);

            services.logout.execute.mockRejectedValueOnce(new Error('database detail'));
            const outage = await post(app, '/auth/logout', { ...JSON_HEADERS, ...BEARER }, {});

            expect(outage.statusCode).toBe(503);
            expect(setCookies(outage)).toEqual([]);
        } finally {
            await app.close();
        }
    });

    it('rejects unsafe or unauthenticated requests before calling the service', async () => {
        const services = createServices();
        const app = await createApp(services);

        try {
            expect((await post(app, '/auth/logout', { 'content-type': 'application/json', ...BEARER }, {})).statusCode).toBe(403);
            expect((await post(app, '/auth/logout', { origin: ORIGIN, 'content-type': 'text/plain', ...BEARER }, 'x')).statusCode).toBe(415);
            expect((await post(app, '/auth/logout', { ...JSON_HEADERS, ...BEARER }, { extra: 1 })).statusCode).toBe(400);

            for (const authorization of [undefined, 'Basic abc', 'Bearer', 'Bearer a b', 'bearer abc', `Bearer ${'a'.repeat(16_385)}`, 'Bearer ab\u00e9']) {
                const response = await post(
                    app,
                    '/auth/logout',
                    { ...JSON_HEADERS, ...(authorization === undefined ? {} : { authorization }) },
                    {}
                );

                expect(response.statusCode).toBe(401);
                expect(response.headers['www-authenticate']).toBe('Bearer');
                expect(setCookies(response)).toEqual([]);
            }

            expect(services.logout.execute).not.toHaveBeenCalled();
        } finally {
            await app.close();
        }
    });
});

describe('CustomerSessionController switch-customer', () => {
    it('switches with the Bearer token, replacing the refresh cookie and returning only the new access token', async () => {
        const services = createServices();
        const app = await createApp(services);

        try {
            const response = await post(app, '/auth/switch-customer', { ...JSON_HEADERS, ...BEARER }, { customerId: '1000000002' });

            expect(response.statusCode).toBe(200);
            expect(response.json()).toEqual({ accessToken: NEW_ACCESS_TOKEN, accessTokenExpiresAtMs: NOW_MS + 60_000 });
            expect(setCookies(response)).toEqual([NEW_REFRESH_COOKIE]);
            expect(response.body).not.toContain(ACCESS_TOKEN);
            expect(services.switcher.execute).toHaveBeenCalledExactlyOnceWith({
                accessToken: ACCESS_TOKEN,
                targetCustomerId: '1000000002',
                auditContext: { origin: 'http' },
            });

            services.switcher.execute.mockResolvedValueOnce({ status: 'unchanged' });
            const unchanged = await post(app, '/auth/switch-customer', { ...JSON_HEADERS, ...BEARER }, { customerId: '1000000001' });

            expect(unchanged.statusCode).toBe(200);
            expect(unchanged.json()).toEqual({ status: 'unchanged' });
            expect(SwitchCustomerResponseSchema.safeParse(unchanged.json()).success).toBe(true);
            expect(setCookies(unchanged)).toEqual([]);
        } finally {
            await app.close();
        }
    });

    it('maps denials without leaking the reason', async () => {
        const services = createServices();
        const app = await createApp(services);
        const attempt = () => post(app, '/auth/switch-customer', { ...JSON_HEADERS, ...BEARER }, { customerId: '1000000002' });

        try {
            services.switcher.execute.mockResolvedValueOnce({ status: 'denied', reasonCode: 'session-not-found', auditPersisted: true });
            const unauthenticated = await attempt();
            expect(unauthenticated.statusCode).toBe(401);
            expect(unauthenticated.headers['www-authenticate']).toBe('Bearer');

            for (const reasonCode of ['target-customer-unavailable', 'membership-unavailable']) {
                services.switcher.execute.mockResolvedValueOnce({ status: 'denied', reasonCode, auditPersisted: true });
                const refused = await attempt();
                expect(refused.statusCode).toBe(403);
                expect(refused.json()).toEqual({ error: 'switch-denied' });
                expect(refused.body).not.toContain('membership');
            }

            services.switcher.execute.mockResolvedValueOnce({ status: 'denied', reasonCode: 'invalid-command', auditPersisted: true });
            expect((await attempt()).statusCode).toBe(400);

            services.switcher.execute.mockRejectedValueOnce(new Error('database detail'));
            const outage = await attempt();
            expect(outage.statusCode).toBe(503);
            expect(outage.body).not.toContain('database');
        } finally {
            await app.close();
        }
    });

    it('validates the Origin, media type and body before the Bearer token is used', async () => {
        const services = createServices();
        const app = await createApp(services);

        try {
            const valid = { customerId: '1000000002' };

            expect((await post(app, '/auth/switch-customer', { 'content-type': 'application/json', ...BEARER }, valid)).statusCode).toBe(403);
            expect((await post(app, '/auth/switch-customer', { origin: ORIGIN, 'content-type': 'text/plain', ...BEARER }, 'x')).statusCode).toBe(415);

            for (const payload of [{}, { customerId: '' }, { customerId: 5 }, { customerId: 'x'.repeat(65) }, { customerId: '1', extra: true }, ['1'], 'text']) {
                expect((await post(app, '/auth/switch-customer', { ...JSON_HEADERS, ...BEARER }, payload)).statusCode).toBe(400);
            }

            expect((await post(app, '/auth/switch-customer', JSON_HEADERS, valid)).statusCode).toBe(401);
            expect(services.switcher.execute).not.toHaveBeenCalled();
        } finally {
            await app.close();
        }
    });
});

describe('CustomerSessionController availability', () => {
    it('answers 503 on every route without the transport configuration or the corresponding service', async () => {
        const requests: ReadonlyArray<readonly [string, Record<string, string>, unknown]> = [
            ['/auth/refresh', { ...JSON_HEADERS, ...REFRESH_COOKIE_HEADER }, {}],
            ['/auth/logout', { ...JSON_HEADERS, ...BEARER }, {}],
            ['/auth/switch-customer', { ...JSON_HEADERS, ...BEARER }, { customerId: '1000000002' }],
        ];

        for (const options of [{ configuration: null }, { refresher: null, logout: null, switcher: null }]) {
            const app = await createApp({ ...createServices(), ...options });

            try {
                for (const [url, headers, payload] of requests) {
                    expect((await post(app, url, headers, payload)).statusCode).toBe(503);
                }
            } finally {
                await app.close();
            }
        }
    });
});

const post = (
    app: Awaited<ReturnType<typeof createApp>>,
    url: string,
    headers: Record<string, string>,
    payload: unknown
) => app.inject({ method: 'POST', url, headers, payload: payload as never });

const setCookies = (response: { headers: Record<string, unknown> }): string[] => {
    const value = response.headers['set-cookie'];

    return value === undefined ? [] : Array.isArray(value) ? (value as string[]) : [value as string];
};

const rotated = (overrides: Record<string, unknown> = {}): unknown => ({
    status: 'rotated',
    value: {
        sessionId: '018f47a2-7b3c-7def-8abc-1234567890ab',
        userId: 'user-1',
        customerId: '1000000001',
        accessToken: NEW_ACCESS_TOKEN,
        accessTokenExpiresAtMs: NOW_MS + 60_000,
        refreshCredential: NEXT_REFRESH,
        refreshCredentialExpiresAtMs: NOW_MS + 3_600_000,
        ...overrides,
    },
});

const createServices = () => ({
    refresher: { execute: vi.fn(async (): Promise<unknown> => rotated()) },
    logout: { execute: vi.fn(async (): Promise<unknown> => ({ status: 'logged-out' })) },
    switcher: {
        execute: vi.fn(
            async (): Promise<unknown> => ({
                status: 'switched',
                value: {
                    accessToken: NEW_ACCESS_TOKEN,
                    accessTokenExpiresAtMs: NOW_MS + 60_000,
                    sessionId: '018f47a2-7b3c-7def-8abc-1234567890ab',
                    refreshCredential: NEXT_REFRESH,
                    refreshCredentialExpiresAtMs: NOW_MS + 3_600_000,
                },
            })
        ),
    },
});

type Services = ReturnType<typeof createServices>;

const createApp = async (
    options: { [K in keyof Services]?: Services[K] | null } & { configuration?: HumanHttpConfiguration | null }
) => {
    const defaults = createServices();
    const has = (key: keyof typeof options) => Object.hasOwn(options, key);
    const testingModule = await Test.createTestingModule({
        controllers: [CustomerSessionController],
        providers: [
            { provide: IAM_DI_TOKENS.HUMAN_HTTP_CONFIGURATION, useValue: has('configuration') ? options.configuration : CONFIGURATION },
            { provide: IAM_DI_TOKENS.CUSTOMER_SESSION_REFRESHER, useValue: has('refresher') ? options.refresher : defaults.refresher },
            { provide: LogoutCustomerSessionService, useValue: has('logout') ? options.logout : defaults.logout },
            { provide: IAM_DI_TOKENS.CUSTOMER_SESSION_SWITCHER, useValue: has('switcher') ? options.switcher : defaults.switcher },
            { provide: COMMON_DI_TOKENS.CLOCK, useValue: { now: () => NOW_MS / 1_000 } },
        ],
    }).compile();
    const app = testingModule.createNestApplication(new FastifyAdapter());
    await app.init();

    return app.getHttpAdapter().getInstance();
};
