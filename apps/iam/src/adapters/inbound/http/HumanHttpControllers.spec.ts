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
import { KeycloakHumanLoginCallbackError } from '../../../application/authentication/CompleteKeycloakHumanLoginCallbackService';
import { OidcProviderUnavailableError } from '../../../application/ports/OidcProviderUnavailableError';
import type { KeycloakHumanLoginFlowPort } from '../../../application/authentication/KeycloakHumanLoginFlowPort';
import { COMMON_DI_TOKENS, IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { parseCustomerId } from '../../../domain/identifiers';
import type { HumanHttpConfiguration } from '../../outbound/config/HumanHttpConfiguration';
import { CustomerSelectionController } from './CustomerSelectionController';
import { HumanLoginController } from './HumanLoginController';
import { ConfirmCustomerSelectionResponseSchema, CustomerSelectionPageSchema } from '../../../contracts/http/SessionHttpContract';

const ORIGIN = 'https://iam.example.test';
const CONFIGURATION: HumanHttpConfiguration = Object.freeze({
    publicOrigin: ORIGIN,
    selectionPath: '/select-customer',
    signedInPath: '/',
});
const NOW_MS = 1_000_000;
const STATE = 'S'.repeat(43);
const LOGIN_BINDING = 'L'.repeat(43);
const TICKET = 'T'.repeat(43);
const SELECTION_BINDING = 'B'.repeat(43);
const REFRESH = 'R'.repeat(43);
const ACCESS_TOKEN = 'synthetic.access.token';
const ISSUER = 'https://keycloak.example.test/realms/iam';
const AUTHORIZATION_URL = `https://keycloak.example.test/auth?state=${STATE}&client_id=synthetic`;
const ALPHA = parseCustomerId('1000000001');
const PAGE = { items: [{ id: ALPHA, label: 'Alpha' }], pagination: { page: 1, pageSize: 25, totalItems: 1, totalPages: 1 } };
const SELECTION_COOKIES = `__Host-iam_selection_ticket=${TICKET}; __Host-iam_selection_binding=${SELECTION_BINDING}`;
const JSON_HEADERS = { origin: ORIGIN, 'content-type': 'application/json' };

describe('HumanLoginController', () => {
    it('starts login with a Lax, state-specific, HttpOnly binding cookie and a no-store redirect', async () => {
        const app = await createApp({ flow: createFlow() });

        try {
            const response = await app.inject({ method: 'GET', url: '/auth/login/start' });

            expect(response.statusCode).toBe(302);
            expect(response.headers.location).toBe(AUTHORIZATION_URL);
            expect(response.headers['set-cookie']).toBe(
                `__Host-iam_login_${STATE}=${LOGIN_BINDING}; Path=/; Max-Age=300; HttpOnly; Secure; SameSite=Lax`
            );
            expect(response.headers['cache-control']).toContain('no-store');
            expect(response.body).not.toContain(LOGIN_BINDING);
        } finally {
            await app.close();
        }
    });

    it('redirects a pending selection with Strict cookies only, never exposing a credential in the URL or body', async () => {
        const flow = createFlow({
            result: {
                status: 'selection-required',
                options: PAGE,
                ticket: TICKET,
                browserBindingToken: SELECTION_BINDING,
                expiresAtMs: NOW_MS + 120_000,
            },
        });
        const app = await createApp({ flow });

        try {
            const response = await app.inject({ method: 'GET', url: callbackUrl(), headers: loginCookie() });
            const cookies = setCookies(response);

            expect(response.statusCode).toBe(302);
            expect(response.headers.location).toBe(`${ORIGIN}/select-customer`);
            expect(flow.completeLogin).toHaveBeenCalledExactlyOnceWith({
                callback: {
                    state: STATE,
                    browserBindingToken: LOGIN_BINDING,
                    authorizationResponseIssuer: ISSUER,
                    code: 'synthetic-code',
                },
                auditContext: { origin: 'http' },
            });
            expect(cookies).toEqual([
                `__Host-iam_login_${STATE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`,
                `__Host-iam_selection_ticket=${TICKET}; Path=/; Max-Age=120; HttpOnly; Secure; SameSite=Strict`,
                `__Host-iam_selection_binding=${SELECTION_BINDING}; Path=/; Max-Age=120; HttpOnly; Secure; SameSite=Strict`,
            ]);
            expect(`${response.headers.location}${response.body}`).not.toMatch(new RegExp(`${TICKET}|${SELECTION_BINDING}|synthetic-code`));
        } finally {
            await app.close();
        }
    });

    it('sets only the refresh cookie for an automatically confirmed login and drops the access token', async () => {
        const flow = createFlow({
            result: {
                status: 'confirmed',
                value: {
                    accessToken: ACCESS_TOKEN,
                    accessTokenExpiresAtMs: NOW_MS + 60_000,
                    sessionId: '018f47a2-7b3c-7def-8abc-1234567890ab',
                    refreshCredential: REFRESH,
                    refreshCredentialExpiresAtMs: NOW_MS + 3_600_000,
                },
            },
        });
        const app = await createApp({ flow });

        try {
            const response = await app.inject({ method: 'GET', url: callbackUrl(), headers: loginCookie() });

            expect(response.statusCode).toBe(302);
            expect(response.headers.location).toBe(`${ORIGIN}/`);
            expect(setCookies(response)).toEqual([
                `__Host-iam_login_${STATE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`,
                `__Host-iam_refresh=${REFRESH}; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Strict`,
            ]);
            expect(JSON.stringify([response.headers, response.body])).not.toContain(ACCESS_TOKEN);
        } finally {
            await app.close();
        }
    });

    it('fails closed with a generic answer for malformed, unbound, denied and failed callbacks', async () => {
        const denied = createFlow({
            result: { status: 'denied', reasonCode: 'no-eligible-customer', auditPersisted: true },
        });
        const app = await createApp({ flow: denied });

        try {
            const bad = async (url: string, headers: Record<string, string> = loginCookie()) =>
                app.inject({ method: 'GET', url, headers });

            // Rejected before the flow is ever called.
            for (const response of [
                await bad(callbackUrl(), {}),
                await bad(callbackUrl(), { cookie: `${loginCookie().cookie}; ${loginCookie().cookie}` }),
                await bad(callbackUrl('&error=access_denied')),
                await bad(`/auth/login/callback?state=short&iss=${encodeURIComponent(ISSUER)}&code=c`, loginCookie()),
                await bad(`/auth/login/callback?state=${STATE}&code=c`),
                await bad(`/auth/login/callback?state=${STATE}&iss=${encodeURIComponent(ISSUER)}`),
                await bad(`/auth/login/callback?state=${STATE}&iss=${encodeURIComponent(ISSUER)}&code=a&code=b`),
            ]) {
                expect(response.statusCode).toBe(400);
                expect(response.body).toBe('Authentication could not be completed. Restart the sign-in flow.');
            }
            expect(denied.completeLogin).not.toHaveBeenCalled();

            // A denied outcome is indistinguishable from any other failure.
            const response = await bad(callbackUrl());
            expect(response.statusCode).toBe(400);
            expect(response.headers.location).toBeUndefined();
            expect(setCookies(response)).toEqual([`__Host-iam_login_${STATE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`]);

            denied.completeLogin.mockRejectedValueOnce(new KeycloakHumanLoginCallbackError());
            expect((await bad(callbackUrl())).statusCode).toBe(400);
            denied.completeLogin.mockRejectedValueOnce(new Error('database detail'));
            const outage = await bad(callbackUrl());
            expect(outage.statusCode).toBe(503);
            expect(outage.body).toBe('Authentication is unavailable.');
            expect(outage.headers['retry-after']).toBeUndefined();

            // The provider itself failed: still no detail, but a retry hint and the spent login binding is cleared.
            denied.completeLogin.mockRejectedValueOnce(new OidcProviderUnavailableError());
            const providerOutage = await bad(callbackUrl());
            expect(providerOutage.statusCode).toBe(503);
            expect(providerOutage.body).toBe('Authentication is unavailable.');
            expect(providerOutage.headers['retry-after']).toBe('30');
            expect(setCookies(providerOutage)).toEqual([`__Host-iam_login_${STATE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`]);
        } finally {
            await app.close();
        }
    });

    it('forwards a provider error as a signal only', async () => {
        const flow = createFlow({ result: { status: 'denied', reasonCode: 'invalid-command', auditPersisted: true } });
        const app = await createApp({ flow });

        try {
            await app.inject({
                method: 'GET',
                url: `/auth/login/callback?state=${STATE}&iss=${encodeURIComponent(ISSUER)}&error=access_denied&error_description=secret-text`,
                headers: loginCookie(),
            });

            expect(flow.completeLogin).toHaveBeenCalledWith(
                expect.objectContaining({
                    callback: expect.objectContaining({ providerError: true }),
                })
            );
            expect(JSON.stringify(flow.completeLogin.mock.calls)).not.toContain('secret-text');
        } finally {
            await app.close();
        }
    });

    it('never sets a cookie from an unusable credential', async () => {
        const flow = createFlow({
            result: {
                status: 'confirmed',
                value: {
                    accessToken: ACCESS_TOKEN,
                    accessTokenExpiresAtMs: NOW_MS + 60_000,
                    sessionId: '018f47a2-7b3c-7def-8abc-1234567890ab',
                    refreshCredential: 'bad value; Domain=evil',
                    refreshCredentialExpiresAtMs: NOW_MS + 3_600_000,
                },
            },
        });
        const app = await createApp({ flow });

        try {
            const response = await app.inject({ method: 'GET', url: callbackUrl(), headers: loginCookie() });

            expect(response.statusCode).toBe(503);
            expect(JSON.stringify(response.headers)).not.toContain('evil');
        } finally {
            await app.close();
        }
    });

    it('answers 503 on every route while the flow or the HTTP transport is not configured', async () => {
        for (const options of [{ flow: null }, { configuration: null }]) {
            const app = await createApp(options);

            try {
                expect((await app.inject({ method: 'GET', url: '/auth/login/start' })).statusCode).toBe(503);
                expect((await app.inject({ method: 'GET', url: callbackUrl(), headers: loginCookie() })).statusCode).toBe(503);
            } finally {
                await app.close();
            }
        }
    });
});

describe('CustomerSelectionController', () => {
    it('lists the current context only with both cookies and valid paging, without caching', async () => {
        const services = createSelectionServices();
        const app = await createApp({ ...services });

        try {
            const response = await app.inject({
                method: 'GET',
                url: '/auth/customer-selection?page=2&pageSize=10',
                headers: { cookie: SELECTION_COOKIES },
            });

            expect(response.statusCode).toBe(200);
            expect(response.json()).toEqual(PAGE);
            expect(CustomerSelectionPageSchema.safeParse(response.json()).success).toBe(true);
            expect(response.headers['cache-control']).toContain('no-store');
            expect(services.lister.execute).toHaveBeenCalledExactlyOnceWith({
                ticket: TICKET,
                browserBindingToken: SELECTION_BINDING,
                page: 2,
                pageSize: 10,
                auditContext: { origin: 'http' },
            });

            for (const url of [
                '/auth/customer-selection?page=0',
                '/auth/customer-selection?page=1.5',
                '/auth/customer-selection?pageSize=101',
                '/auth/customer-selection?pageSize=9',
                '/auth/customer-selection?page=1&page=2',
                '/auth/customer-selection?sort=name',
            ]) {
                const rejected = await app.inject({ method: 'GET', url, headers: { cookie: SELECTION_COOKIES } });
                expect(rejected.statusCode).toBe(400);
            }

            expect((await app.inject({ method: 'GET', url: '/auth/customer-selection' })).statusCode).toBe(401);
            expect(
                (
                    await app.inject({
                        method: 'GET',
                        url: '/auth/customer-selection',
                        headers: { cookie: `__Host-iam_selection_ticket=${TICKET}` },
                    })
                ).statusCode
            ).toBe(401);
            expect(services.lister.execute).toHaveBeenCalledOnce();
        } finally {
            await app.close();
        }
    });

    it('clears the selection cookies when the context is no longer available', async () => {
        const services = createSelectionServices();
        services.lister.execute.mockReturnValueOnce({ status: 'unavailable', auditPersisted: true });
        const app = await createApp({ ...services });

        try {
            const response = await app.inject({
                method: 'GET',
                url: '/auth/customer-selection',
                headers: { cookie: SELECTION_COOKIES },
            });

            expect(response.statusCode).toBe(401);
            expect(response.json()).toEqual({ error: 'selection-unavailable' });
            expect(setCookies(response)).toEqual([
                '__Host-iam_selection_ticket=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict',
                '__Host-iam_selection_binding=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict',
            ]);
        } finally {
            await app.close();
        }
    });

    it('requires the exact Origin and a JSON body before reading cookies or calling any service', async () => {
        const services = createSelectionServices();
        const app = await createApp({ ...services });

        try {
            const post = (path: string, headers: Record<string, string>, payload: unknown = {}) =>
                app.inject({ method: 'POST', url: path, headers, payload: payload as never });

            for (const path of ['/auth/customer-selection/confirm', '/auth/customer-selection/cancel']) {
                // No cookies at all: the Origin and media-type checks still come first.
                expect((await post(path, { 'content-type': 'application/json' })).statusCode).toBe(403);
                expect((await post(path, { ...JSON_HEADERS, origin: 'https://evil.example' })).statusCode).toBe(403);
                expect((await post(path, { ...JSON_HEADERS, origin: `${ORIGIN}/` })).statusCode).toBe(403);
                expect((await post(path, { ...JSON_HEADERS, origin: 'null' })).statusCode).toBe(403);
                expect((await post(path, { origin: ORIGIN, 'content-type': 'text/plain' }, 'x')).statusCode).toBe(415);
                expect((await post(path, { origin: ORIGIN, 'content-type': 'application/x-www-form-urlencoded' }, 'a=b')).statusCode).toBe(415);
                expect((await post(path, JSON_HEADERS)).statusCode).toBe(401);
            }

            expect(services.confirmer.execute).not.toHaveBeenCalled();
            expect(services.canceller.execute).not.toHaveBeenCalled();
        } finally {
            await app.close();
        }
    });

    it('confirms with the refresh cookie, the access token in the body only, and the selection cookies cleared', async () => {
        const services = createSelectionServices();
        const app = await createApp({ ...services });

        try {
            const response = await app.inject({
                method: 'POST',
                url: '/auth/customer-selection/confirm',
                headers: { ...JSON_HEADERS, cookie: SELECTION_COOKIES },
                payload: { customerId: ALPHA },
            });

            expect(response.statusCode).toBe(200);
            expect(response.json()).toEqual({ accessToken: ACCESS_TOKEN, accessTokenExpiresAtMs: NOW_MS + 60_000 });
            expect(ConfirmCustomerSelectionResponseSchema.safeParse(response.json()).success).toBe(true);
            expect(response.body).not.toContain(REFRESH);
            expect(setCookies(response)).toEqual([
                `__Host-iam_refresh=${REFRESH}; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Strict`,
                '__Host-iam_selection_ticket=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict',
                '__Host-iam_selection_binding=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict',
            ]);
            expect(services.confirmer.execute).toHaveBeenCalledExactlyOnceWith({
                ticket: TICKET,
                browserBindingToken: SELECTION_BINDING,
                customerId: ALPHA,
                auditContext: { origin: 'http' },
            });

            // Automatic confirmation sends no customer; unexpected bodies are refused before any service call.
            await app.inject({
                method: 'POST',
                url: '/auth/customer-selection/confirm',
                headers: { ...JSON_HEADERS, cookie: SELECTION_COOKIES },
                payload: {},
            });
            expect(services.confirmer.execute).toHaveBeenLastCalledWith({
                ticket: TICKET,
                browserBindingToken: SELECTION_BINDING,
                auditContext: { origin: 'http' },
            });

            for (const payload of [{ customerId: 5 }, { customerId: '' }, { customerId: ALPHA, extra: true }, [ALPHA], 'text']) {
                const rejected = await app.inject({
                    method: 'POST',
                    url: '/auth/customer-selection/confirm',
                    headers: { ...JSON_HEADERS, cookie: SELECTION_COOKIES },
                    payload: payload as never,
                });
                expect(rejected.statusCode).toBe(400);
            }
            expect(services.confirmer.execute).toHaveBeenCalledTimes(2);
        } finally {
            await app.close();
        }
    });

    it('maps the other confirmation outcomes without leaking reasons', async () => {
        const services = createSelectionServices();
        const app = await createApp({ ...services });
        const confirm = () =>
            app.inject({
                method: 'POST',
                url: '/auth/customer-selection/confirm',
                headers: { ...JSON_HEADERS, cookie: SELECTION_COOKIES },
                payload: {},
            });

        try {
            services.confirmer.execute.mockResolvedValueOnce({ status: 'selection-required', options: PAGE });
            const required = await confirm();
            expect(required.statusCode).toBe(200);
            expect(required.json()).toEqual({ status: 'selection-required', options: PAGE });
            expect(ConfirmCustomerSelectionResponseSchema.safeParse(required.json()).success).toBe(true);
            expect(setCookies(required)).toEqual([]); // the context stays pending

            services.confirmer.execute.mockResolvedValueOnce({ status: 'denied', reasonCode: 'selection-context-unavailable', auditPersisted: true });
            const gone = await confirm();
            expect(gone.statusCode).toBe(401);
            expect(setCookies(gone)).toHaveLength(2);

            services.confirmer.execute.mockResolvedValueOnce({ status: 'denied', reasonCode: 'customer-not-eligible', auditPersisted: true });
            const refused = await confirm();
            expect(refused.statusCode).toBe(403);
            expect(refused.json()).toEqual({ error: 'selection-denied' });
            expect(refused.body).not.toContain('eligible');

            services.confirmer.execute.mockRejectedValueOnce(new Error('database detail'));
            const outage = await confirm();
            expect(outage.statusCode).toBe(503);
            expect(outage.body).not.toContain('database');
        } finally {
            await app.close();
        }
    });

    it('cancels the pending context and clears its cookies', async () => {
        const services = createSelectionServices();
        const app = await createApp({ ...services });
        const cancel = (payload: unknown = {}) =>
            app.inject({
                method: 'POST',
                url: '/auth/customer-selection/cancel',
                headers: { ...JSON_HEADERS, cookie: SELECTION_COOKIES },
                payload: payload as never,
            });

        try {
            const response = await cancel();

            expect(response.statusCode).toBe(204);
            expect(response.body).toBe('');
            expect(setCookies(response)).toHaveLength(2);
            expect(services.canceller.execute).toHaveBeenCalledExactlyOnceWith({
                ticket: TICKET,
                browserBindingToken: SELECTION_BINDING,
                auditContext: { origin: 'http' },
            });

            services.canceller.execute.mockReturnValueOnce({ status: 'unavailable', auditPersisted: true });
            expect((await cancel()).statusCode).toBe(401);
            expect((await cancel({ customerId: ALPHA })).statusCode).toBe(400);
        } finally {
            await app.close();
        }
    });

    it('answers 503 while the transport or its services are not configured', async () => {
        for (const options of [{ configuration: null }, { lister: null, confirmer: null, canceller: null }]) {
            const app = await createApp(options);

            try {
                expect(
                    (await app.inject({ method: 'GET', url: '/auth/customer-selection', headers: { cookie: SELECTION_COOKIES } })).statusCode
                ).toBe(503);
                expect(
                    (
                        await app.inject({
                            method: 'POST',
                            url: '/auth/customer-selection/confirm',
                            headers: { ...JSON_HEADERS, cookie: SELECTION_COOKIES },
                            payload: {},
                        })
                    ).statusCode
                ).toBe(503);
            } finally {
                await app.close();
            }
        }
    });
});

const loginCookie = () => ({ cookie: `__Host-iam_login_${STATE}=${LOGIN_BINDING}` });
const callbackUrl = (extra = '') =>
    `/auth/login/callback?state=${STATE}&iss=${encodeURIComponent(ISSUER)}&code=synthetic-code${extra}`;
const setCookies = (response: { headers: Record<string, unknown> }): string[] => {
    const value = response.headers['set-cookie'];

    return value === undefined ? [] : Array.isArray(value) ? (value as string[]) : [value as string];
};

const createFlow = (options: { readonly result?: unknown } = {}) =>
    ({
        startAuthorization: vi.fn(() => ({
            authorizationUrl: AUTHORIZATION_URL,
            browserBindingToken: LOGIN_BINDING,
            expiresAtMs: NOW_MS + 300_000,
        })),
        completeLogin: vi.fn(async () => options.result),
    }) as unknown as KeycloakHumanLoginFlowPort & { completeLogin: ReturnType<typeof vi.fn> };

const createSelectionServices = () => ({
    lister: { execute: vi.fn((): unknown => ({ status: 'listed', page: PAGE })) },
    confirmer: {
        execute: vi.fn(async (): Promise<unknown> => ({
            status: 'confirmed',
            value: {
                accessToken: ACCESS_TOKEN,
                accessTokenExpiresAtMs: NOW_MS + 60_000,
                sessionId: '018f47a2-7b3c-7def-8abc-1234567890ab',
                refreshCredential: REFRESH,
                refreshCredentialExpiresAtMs: NOW_MS + 3_600_000,
            },
        })),
    },
    canceller: { execute: vi.fn((): unknown => ({ status: 'cancelled' })) },
});

type AppOptions = Partial<{
    flow: unknown;
    configuration: unknown;
    lister: unknown;
    confirmer: unknown;
    canceller: unknown;
}>;

const createApp = async (options: AppOptions) => {
    const selection = createSelectionServices();
    const has = (key: keyof AppOptions) => Object.hasOwn(options, key);
    const testingModule = await Test.createTestingModule({
        controllers: [HumanLoginController, CustomerSelectionController],
        providers: [
            { provide: IAM_DI_TOKENS.KEYCLOAK_HUMAN_LOGIN_FLOW, useValue: has('flow') ? options.flow : createFlow() },
            { provide: IAM_DI_TOKENS.HUMAN_HTTP_CONFIGURATION, useValue: has('configuration') ? options.configuration : CONFIGURATION },
            { provide: IAM_DI_TOKENS.CUSTOMER_SELECTION_LISTER, useValue: has('lister') ? options.lister : selection.lister },
            { provide: IAM_DI_TOKENS.CUSTOMER_SELECTION_CONFIRMER, useValue: has('confirmer') ? options.confirmer : selection.confirmer },
            { provide: IAM_DI_TOKENS.CUSTOMER_SELECTION_CANCELLER, useValue: has('canceller') ? options.canceller : selection.canceller },
            { provide: COMMON_DI_TOKENS.CLOCK, useValue: { now: () => NOW_MS / 1_000 } },
        ],
    }).compile();
    const app = testingModule.createNestApplication(new FastifyAdapter());
    await app.init();

    return app.getHttpAdapter().getInstance();
};
