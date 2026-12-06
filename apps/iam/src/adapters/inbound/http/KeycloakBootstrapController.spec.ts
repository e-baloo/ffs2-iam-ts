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
import {
    KeycloakAuthorizationCallbackError,
    type CompleteKeycloakAuthorizationCallbackCommand,
} from '../../../application/authentication/CompleteKeycloakAuthorizationCallbackService';
import {
    KeycloakBootstrapFlowUnavailableError,
    type KeycloakBootstrapFlowPort,
} from '../../../application/authentication/KeycloakBootstrapFlowPort';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { KeycloakBootstrapController } from './KeycloakBootstrapController';

const STATE = 'S'.repeat(43);
const BROWSER_BINDING = 'B'.repeat(43);
const ISSUER = 'http://localhost:19401/oidc';
const AUTHORIZATION_URL = new URL('http://localhost:19401/oidc/auth');
AUTHORIZATION_URL.searchParams.set('state', STATE);
AUTHORIZATION_URL.searchParams.set('client_id', 'synthetic-client');

describe('KeycloakBootstrapController', () => {
    it('sets a state-specific secure browser binding cookie and redirects without caching', async () => {
        const flow = createFlow();
        const app = await createApp(flow);

        try {
            const response = await app.inject({ method: 'GET', url: '/auth/oidc/start' });
            const cookie = response.headers['set-cookie'];

            expect(response.statusCode).toBe(302);
            expect(response.headers.location).toBe(AUTHORIZATION_URL.toString());
            expect(cookie).toContain(`__Host-iam_oidc_${STATE}=${BROWSER_BINDING}`);
            expect(cookie).toContain('HttpOnly');
            expect(cookie).toContain('Secure');
            expect(cookie).toContain('SameSite=Lax');
            expect(cookie).toContain('Path=/');
            expect(response.headers['cache-control']).toContain('no-store');
            expect(response.headers['referrer-policy']).toBe('no-referrer');
            expect(response.body).not.toContain(BROWSER_BINDING);
        } finally {
            await app.close();
        }
    });

    it('passes only the bound callback inputs and returns a non-cacheable response without credentials', async () => {
        const flow = createFlow();
        const app = await createApp(flow);
        const code = 'synthetic-one-time-code';
        const token = 'synthetic-provider-token';
        const query = new URLSearchParams({ state: STATE, iss: ISSUER, code });

        try {
            const response = await app.inject({
                method: 'GET',
                url: `/auth/oidc/callback?${query.toString()}`,
                headers: { cookie: `__Host-iam_oidc_${STATE}=${BROWSER_BINDING}` },
            });

            expect(response.statusCode).toBe(200);
            expect(response.body).toContain('bootstrap completed');
            expect(response.body).not.toContain(code);
            expect(response.body).not.toContain(token);
            expect(response.headers['cache-control']).toContain('no-store');
            expect(response.headers['referrer-policy']).toBe('no-referrer');
            expect(response.headers['set-cookie']).toContain(`__Host-iam_oidc_${STATE}=;`);
            expect(response.headers['set-cookie']).toContain('Max-Age=0');
            expect(flow.completeCallback).toHaveBeenCalledWith({
                state: STATE,
                browserBindingToken: BROWSER_BINDING,
                authorizationResponseIssuer: ISSUER,
                code,
            });
        } finally {
            await app.close();
        }
    });

    it('rejects a wrong binding through the flow and duplicate authorization parameters before delegation', async () => {
        const flow = createFlow();
        const app = await createApp(flow);

        try {
            const wrongCookie = await app.inject({
                method: 'GET',
                url: `/auth/oidc/callback?state=${STATE}&iss=${encodeURIComponent(ISSUER)}&code=synthetic-code`,
                headers: { cookie: `__Host-iam_oidc_${STATE}=${'W'.repeat(43)}` },
            });
            expect(wrongCookie.statusCode).toBe(400);
            expect(wrongCookie.body).not.toContain('synthetic-code');
            expect(wrongCookie.headers['set-cookie']).toContain('Max-Age=0');

            const duplicateCode = await app.inject({
                method: 'GET',
                url: `/auth/oidc/callback?state=${STATE}&iss=${encodeURIComponent(ISSUER)}&code=one&code=two`,
                headers: { cookie: `__Host-iam_oidc_${STATE}=${BROWSER_BINDING}` },
            });
            expect(duplicateCode.statusCode).toBe(400);

            const duplicateError = await app.inject({
                method: 'GET',
                url: `/auth/oidc/callback?state=${STATE}&iss=${encodeURIComponent(ISSUER)}&code=one&error=a&error=b`,
                headers: { cookie: `__Host-iam_oidc_${STATE}=${BROWSER_BINDING}` },
            });
            expect(duplicateError.statusCode).toBe(400);
            expect(flow.completeCallback).toHaveBeenCalledOnce();
        } finally {
            await app.close();
        }
    });

    it('does not reflect provider error details and marks provider failure for one-time transaction consumption', async () => {
        const flow = createFlow();
        const app = await createApp(flow);
        const providerDetail = 'synthetic-provider-error-description';

        try {
            const response = await app.inject({
                method: 'GET',
                url: `/auth/oidc/callback?state=${STATE}&iss=${encodeURIComponent(ISSUER)}&error=access_denied&error_description=${providerDetail}`,
                headers: { cookie: `__Host-iam_oidc_${STATE}=${BROWSER_BINDING}` },
            });

            expect(response.statusCode).toBe(400);
            expect(response.body).not.toContain(providerDetail);
            expect(flow.completeCallback).toHaveBeenCalledWith({
                state: STATE,
                browserBindingToken: BROWSER_BINDING,
                authorizationResponseIssuer: ISSUER,
                providerError: true,
            });
        } finally {
            await app.close();
        }
    });

    it('keeps both routes closed when Keycloak is not configured', async () => {
        const flow = createFlow({ unavailable: true });
        const app = await createApp(flow);

        try {
            const startResponse = await app.inject({ method: 'GET', url: '/auth/oidc/start' });
            expect(startResponse.statusCode).toBe(503);
            expect(startResponse.body).not.toContain(BROWSER_BINDING);

            const callbackResponse = await app.inject({
                method: 'GET',
                url: `/auth/oidc/callback?state=${STATE}&iss=${encodeURIComponent(ISSUER)}&code=synthetic-code`,
                headers: { cookie: `__Host-iam_oidc_${STATE}=${BROWSER_BINDING}` },
            });
            expect(callbackResponse.statusCode).toBe(503);
            expect(callbackResponse.body).not.toContain('synthetic-code');
        } finally {
            await app.close();
        }
    });
});

const createFlow = (options: { readonly unavailable?: boolean } = {}) => {
    const flow: KeycloakBootstrapFlowPort = {
        startAuthorization: () => {
            if (options.unavailable === true) {
                throw new KeycloakBootstrapFlowUnavailableError();
            }

            return {
                authorizationUrl: AUTHORIZATION_URL.toString(),
                browserBindingToken: BROWSER_BINDING,
                expiresAtMs: Date.now() + 300_000,
            };
        },
        completeCallback: vi.fn(async (command: CompleteKeycloakAuthorizationCallbackCommand) => {
            if (options.unavailable === true) {
                throw new KeycloakBootstrapFlowUnavailableError();
            }

            if (command.browserBindingToken !== BROWSER_BINDING || command.providerError === true) {
                throw new KeycloakAuthorizationCallbackError();
            }
        }),
    };

    return flow;
};

const createApp = async (flow: KeycloakBootstrapFlowPort) => {
    const testingModule = await Test.createTestingModule({
        controllers: [KeycloakBootstrapController],
        providers: [{ provide: IAM_DI_TOKENS.KEYCLOAK_BOOTSTRAP_FLOW, useValue: flow }],
    }).compile();
    const app = testingModule.createNestApplication(new FastifyAdapter());
    await app.init();

    return app.getHttpAdapter().getInstance();
};
