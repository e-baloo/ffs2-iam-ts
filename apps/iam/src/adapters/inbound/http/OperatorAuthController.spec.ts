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
import type { KeycloakOperatorLoginFlowPort } from '../../../application/operator-sessions/CompleteKeycloakOperatorLoginFlowService';
import { COMMON_DI_TOKENS, IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import type { HumanHttpConfiguration } from '../../outbound/config/HumanHttpConfiguration';
import { OperatorAuthController } from './OperatorAuthController';
import { SessionTokensSchema } from '../../../contracts/http/CommonHttpContract';

const ORIGIN = 'https://iam.example.test';
const CONFIGURATION: HumanHttpConfiguration = Object.freeze({
    publicOrigin: ORIGIN,
    selectionPath: '/select-customer',
    signedInPath: '/',
});
const SIGNED_IN_PATH = '/operator-console';
const NOW_MS = 1_000_000;
const STATE = 'S'.repeat(43);
const LOGIN_BINDING = 'L'.repeat(43);
const REFRESH = 'R'.repeat(43);
const NEXT_REFRESH = 'N'.repeat(43);
const ACCESS_TOKEN = 'synthetic.operator.access.token';
const ISSUER = 'https://keycloak.example.test/realms/operators';
const AUTHORIZATION_URL = `https://keycloak.example.test/auth?state=${STATE}&client_id=synthetic-operator`;
const JSON_HEADERS = { origin: ORIGIN, 'content-type': 'application/json' };
const EXPIRED_LOGIN_BINDING = `__Host-iam_login_${STATE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;
const CREATED = Object.freeze({
    status: 'created',
    value: {
        sessionId: '018f47a2-7b3c-7def-8abc-1234567890ab',
        userId: 'operator',
        accessToken: ACCESS_TOKEN,
        accessTokenExpiresAtMs: NOW_MS + 60_000,
        refreshCredential: REFRESH,
        refreshCredentialExpiresAtMs: NOW_MS + 3_600_000,
    },
});

describe('OperatorAuthController login', () => {
    it('starts login with a Lax, state-specific, HttpOnly binding cookie and a no-store redirect', async () => {
        const app = await createApp({});

        try {
            const response = await app.inject({ method: 'GET', url: '/operator/auth/login/start' });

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

    it('sets only the operator refresh cookie, redirects to the operator console and drops the access token', async () => {
        const flow = createFlow(CREATED);
        const app = await createApp({ flow });

        try {
            const response = await app.inject({ method: 'GET', url: callbackUrl(), headers: loginCookie() });

            expect(response.statusCode).toBe(302);
            expect(response.headers.location).toBe(`${ORIGIN}${SIGNED_IN_PATH}`);
            expect(flow.completeLogin).toHaveBeenCalledExactlyOnceWith({
                callback: {
                    state: STATE,
                    browserBindingToken: LOGIN_BINDING,
                    authorizationResponseIssuer: ISSUER,
                    code: 'synthetic-code',
                },
                auditContext: { origin: 'http' },
            });
            expect(setCookies(response)).toEqual([
                EXPIRED_LOGIN_BINDING,
                `__Host-iam_operator_refresh=${REFRESH}; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Strict`,
            ]);
            expect(JSON.stringify([response.headers, response.body])).not.toMatch(
                new RegExp(`${ACCESS_TOKEN}|synthetic-code|${LOGIN_BINDING}`)
            );
        } finally {
            await app.close();
        }
    });

    it('fails closed with one generic answer for malformed, unbound, denied (not an operator) and failed callbacks', async () => {
        const flow = createFlow({ status: 'denied', reasonCode: 'operator-session-creation-unavailable', auditPersisted: true });
        const app = await createApp({ flow });

        try {
            const bad = async (url: string, headers: Record<string, string> = loginCookie()) =>
                app.inject({ method: 'GET', url, headers });

            for (const response of [
                await bad(callbackUrl(), {}),
                await bad(callbackUrl(), { cookie: `${loginCookie().cookie}; ${loginCookie().cookie}` }),
                await bad(callbackUrl('&error=access_denied')),
                await bad(`/operator/auth/login/callback?state=short&iss=${encodeURIComponent(ISSUER)}&code=c`, loginCookie()),
                await bad(`/operator/auth/login/callback?state=${STATE}&code=c`),
                await bad(`/operator/auth/login/callback?state=${STATE}&iss=${encodeURIComponent(ISSUER)}`),
                await bad(`/operator/auth/login/callback?state=${STATE}&iss=${encodeURIComponent(ISSUER)}&code=a&code=b`),
            ]) {
                expect(response.statusCode).toBe(400);
                expect(response.body).toBe('Authentication could not be completed. Restart the sign-in flow.');
            }
            expect(flow.completeLogin).not.toHaveBeenCalled();

            // A denied outcome is indistinguishable from any other failure and sets no session cookie.
            const response = await bad(callbackUrl());
            expect(response.statusCode).toBe(400);
            expect(response.headers.location).toBeUndefined();
            expect(setCookies(response)).toEqual([EXPIRED_LOGIN_BINDING]);

            flow.completeLogin.mockRejectedValueOnce(new KeycloakHumanLoginCallbackError());
            expect((await bad(callbackUrl())).statusCode).toBe(400);
            flow.completeLogin.mockRejectedValueOnce(new Error('database detail'));
            const outage = await bad(callbackUrl());
            expect(outage.statusCode).toBe(503);
            expect(outage.headers['retry-after']).toBeUndefined();

            flow.completeLogin.mockRejectedValueOnce(new OidcProviderUnavailableError());
            const providerOutage = await bad(callbackUrl());
            expect(providerOutage.statusCode).toBe(503);
            expect(providerOutage.headers['retry-after']).toBe('30');
            expect(outage.body).toBe('Authentication is unavailable.');
        } finally {
            await app.close();
        }
    });

    it('forwards a provider error as a signal only and never sets a cookie from an unusable credential', async () => {
        const flow = createFlow({ status: 'denied', reasonCode: 'invalid-command', auditPersisted: true });
        const app = await createApp({ flow });

        try {
            await app.inject({
                method: 'GET',
                url: `/operator/auth/login/callback?state=${STATE}&iss=${encodeURIComponent(ISSUER)}&error=access_denied&error_description=secret-text`,
                headers: loginCookie(),
            });

            expect(flow.completeLogin).toHaveBeenCalledWith(
                expect.objectContaining({ callback: expect.objectContaining({ providerError: true }) })
            );
            expect(JSON.stringify(flow.completeLogin.mock.calls)).not.toContain('secret-text');
        } finally {
            await app.close();
        }

        const unusable = await createApp({
            flow: createFlow({ ...CREATED, value: { ...CREATED.value, refreshCredential: 'bad value; Domain=evil' } }),
        });

        try {
            const response = await unusable.inject({ method: 'GET', url: callbackUrl(), headers: loginCookie() });

            expect(response.statusCode).toBe(503);
            expect(JSON.stringify(response.headers)).not.toContain('evil');
        } finally {
            await unusable.close();
        }
    });

    it('answers 503 on both login routes while the flow, the HTTP transport or the console path is not configured', async () => {
        for (const options of [{ flow: null }, { configuration: null }, { signedInPath: null }]) {
            const app = await createApp(options);

            try {
                expect((await app.inject({ method: 'GET', url: '/operator/auth/login/start' })).statusCode).toBe(503);
                expect((await app.inject({ method: 'GET', url: callbackUrl(), headers: loginCookie() })).statusCode).toBe(503);
            } finally {
                await app.close();
            }
        }
    });
});

describe('OperatorAuthController refresh and logout', () => {
    const rotated = {
        status: 'rotated',
        value: {
            sessionId: '018f47a2-7b3c-7def-8abc-1234567890ab',
            userId: 'operator',
            accessToken: ACCESS_TOKEN,
            accessTokenExpiresAtMs: NOW_MS + 60_000,
            refreshCredential: NEXT_REFRESH,
            refreshCredentialExpiresAtMs: NOW_MS + 3_600_000,
        },
    };

    it('rotates the refresh cookie and returns the access token in the body only', async () => {
        const refresher = { execute: vi.fn(async (): Promise<unknown> => rotated) };
        const app = await createApp({ refresher });

        try {
            const response = await app.inject({
                method: 'POST',
                url: '/operator/auth/refresh',
                headers: { ...JSON_HEADERS, cookie: `__Host-iam_operator_refresh=${REFRESH}` },
                payload: {},
            });

            expect(response.statusCode).toBe(200);
            expect(response.json()).toEqual({ accessToken: ACCESS_TOKEN, accessTokenExpiresAtMs: NOW_MS + 60_000 });
            expect(SessionTokensSchema.safeParse(response.json()).success).toBe(true);
            expect(setCookies(response)).toEqual([
                `__Host-iam_operator_refresh=${NEXT_REFRESH}; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Strict`,
            ]);
            expect(refresher.execute).toHaveBeenCalledExactlyOnceWith({ refreshCredential: REFRESH, auditContext: { origin: 'http' } });
            expect(response.body).not.toContain(NEXT_REFRESH);
        } finally {
            await app.close();
        }
    });

    it('gates refresh on Origin, media type, body and the operator cookie, and never accepts the human cookie', async () => {
        const refresher = { execute: vi.fn(async (): Promise<unknown> => rotated) };
        const app = await createApp({ refresher });

        try {
            const post = (headers: Record<string, string>, payload: unknown = {}) =>
                app.inject({ method: 'POST', url: '/operator/auth/refresh', headers, payload: payload as never });
            const cookie = `__Host-iam_operator_refresh=${REFRESH}`;

            expect((await post({ 'content-type': 'application/json', cookie })).statusCode).toBe(403);
            expect((await post({ origin: 'https://evil.example.test', 'content-type': 'application/json', cookie })).statusCode).toBe(403);
            expect((await post({ origin: ORIGIN, 'content-type': 'text/plain', cookie }, 'x')).statusCode).toBe(415);
            expect((await post({ ...JSON_HEADERS, cookie }, { extra: 1 })).statusCode).toBe(400);
            expect((await post({ ...JSON_HEADERS })).statusCode).toBe(401);
            expect((await post({ ...JSON_HEADERS, cookie: `__Host-iam_refresh=${REFRESH}` })).statusCode).toBe(401);
            expect((await post({ ...JSON_HEADERS, cookie: `${cookie}; ${cookie}` })).statusCode).toBe(401);
            expect(refresher.execute).not.toHaveBeenCalled();
        } finally {
            await app.close();
        }
    });

    it('answers a denied refresh with 401 and no cookie change, and a failure with 503', async () => {
        const refresher = {
            execute: vi.fn(async (): Promise<unknown> => ({ status: 'denied', reasonCode: 'refresh-credential-unavailable' })),
        };
        const app = await createApp({ refresher });
        const request = () =>
            app.inject({
                method: 'POST',
                url: '/operator/auth/refresh',
                headers: { ...JSON_HEADERS, cookie: `__Host-iam_operator_refresh=${REFRESH}` },
                payload: {},
            });

        try {
            const denied = await request();

            expect(denied.statusCode).toBe(401);
            expect(denied.json()).toEqual({ error: 'refresh-unavailable' });
            expect(setCookies(denied)).toEqual([]);

            refresher.execute.mockRejectedValueOnce(new Error('signer detail'));
            const outage = await request();

            expect(outage.statusCode).toBe(503);
            expect(outage.body).not.toContain('signer detail');

            refresher.execute.mockResolvedValueOnce({ ...rotated, value: { ...rotated.value, refreshCredential: 'bad; Domain=evil' } });
            const unusable = await request();

            expect(unusable.statusCode).toBe(503);
            expect(JSON.stringify(unusable.headers)).not.toContain('evil');
        } finally {
            await app.close();
        }
    });

    it('logs out with the Bearer operator token, clearing the refresh cookie whatever the outcome', async () => {
        const logoutService = { execute: vi.fn(async (): Promise<unknown> => ({ status: 'logged-out' })) };
        const app = await createApp({ logoutService });
        const logout = (headers: Record<string, string>, payload: unknown = {}) =>
            app.inject({ method: 'POST', url: '/operator/auth/logout', headers, payload: payload as never });

        try {
            const ok = await logout({ ...JSON_HEADERS, authorization: `Bearer ${ACCESS_TOKEN}` });

            expect(ok.statusCode).toBe(204);
            expect(setCookies(ok)).toEqual(['__Host-iam_operator_refresh=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict']);
            expect(logoutService.execute).toHaveBeenCalledExactlyOnceWith({
                accessToken: ACCESS_TOKEN,
                auditContext: { origin: 'http' },
            });

            logoutService.execute.mockResolvedValueOnce({ status: 'denied', reasonCode: 'session-not-found', auditPersisted: true });
            const denied = await logout({ ...JSON_HEADERS, authorization: `Bearer ${ACCESS_TOKEN}` });

            expect(denied.statusCode).toBe(401);
            expect(setCookies(denied)).toHaveLength(1);

            expect((await logout({ ...JSON_HEADERS })).statusCode).toBe(401);
            expect((await logout({ ...JSON_HEADERS, authorization: `Bearer ${ACCESS_TOKEN}` }, { x: 1 })).statusCode).toBe(400);
            expect((await logout({ 'content-type': 'application/json', authorization: `Bearer ${ACCESS_TOKEN}` })).statusCode).toBe(403);

            logoutService.execute.mockRejectedValueOnce(new Error('database detail'));
            expect((await logout({ ...JSON_HEADERS, authorization: `Bearer ${ACCESS_TOKEN}` })).statusCode).toBe(503);
        } finally {
            await app.close();
        }
    });

    it('answers 503 on refresh and logout while the transport or their services are not configured', async () => {
        for (const options of [{ configuration: null }, { refresher: null, logoutService: null }]) {
            const app = await createApp(options);

            try {
                for (const url of ['/operator/auth/refresh', '/operator/auth/logout']) {
                    const response = await app.inject({
                        method: 'POST',
                        url,
                        headers: { ...JSON_HEADERS, authorization: `Bearer ${ACCESS_TOKEN}`, cookie: `__Host-iam_operator_refresh=${REFRESH}` },
                        payload: {},
                    });

                    expect(response.statusCode).toBe(503);
                }
            } finally {
                await app.close();
            }
        }
    });
});

const loginCookie = () => ({ cookie: `__Host-iam_login_${STATE}=${LOGIN_BINDING}` });
const callbackUrl = (extra = '') =>
    `/operator/auth/login/callback?state=${STATE}&iss=${encodeURIComponent(ISSUER)}&code=synthetic-code${extra}`;
const setCookies = (response: { headers: Record<string, unknown> }): string[] => {
    const value = response.headers['set-cookie'];

    return value === undefined ? [] : Array.isArray(value) ? (value as string[]) : [value as string];
};

const createFlow = (result: unknown = CREATED) =>
    ({
        startAuthorization: vi.fn(() => ({
            authorizationUrl: AUTHORIZATION_URL,
            browserBindingToken: LOGIN_BINDING,
            expiresAtMs: NOW_MS + 300_000,
        })),
        completeLogin: vi.fn(async () => result),
    }) as unknown as KeycloakOperatorLoginFlowPort & { completeLogin: ReturnType<typeof vi.fn> };

type AppOptions = Partial<{
    flow: unknown;
    signedInPath: string | null;
    configuration: HumanHttpConfiguration | null;
    refresher: unknown;
    logoutService: unknown;
}>;

const createApp = async (options: AppOptions) => {
    const has = (key: keyof AppOptions) => Object.hasOwn(options, key);
    const testingModule = await Test.createTestingModule({
        controllers: [OperatorAuthController],
        providers: [
            { provide: IAM_DI_TOKENS.KEYCLOAK_OPERATOR_LOGIN_FLOW, useValue: has('flow') ? options.flow : createFlow() },
            { provide: IAM_DI_TOKENS.OPERATOR_LOGIN_SIGNED_IN_PATH, useValue: has('signedInPath') ? options.signedInPath : SIGNED_IN_PATH },
            { provide: IAM_DI_TOKENS.HUMAN_HTTP_CONFIGURATION, useValue: has('configuration') ? options.configuration : CONFIGURATION },
            { provide: IAM_DI_TOKENS.OPERATOR_SESSION_REFRESHER, useValue: has('refresher') ? options.refresher : { execute: vi.fn() } },
            { provide: IAM_DI_TOKENS.OPERATOR_SESSION_LOGOUT, useValue: has('logoutService') ? options.logoutService : { execute: vi.fn() } },
            { provide: COMMON_DI_TOKENS.CLOCK, useValue: { now: () => NOW_MS / 1_000 } },
        ],
    }).compile();
    const app = testingModule.createNestApplication(new FastifyAdapter());
    await app.init();

    return app.getHttpAdapter().getInstance();
};
