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
import type { AccessTokenPublicKeySetPort, PublishedKeySet } from '../../../application/ports/AccessTokenPublicKeySetPort';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { JwksResponseSchema } from '../../../contracts/http/JwksHttpContract';
import { JwksController } from './JwksController';

const KEY_SET: PublishedKeySet = Object.freeze({
    keys: Object.freeze([
        { kty: 'RSA', use: 'sig', alg: 'RS256', kid: 'iam-key-v2', n: 'AQAB-modulus-new', e: 'AQAB' },
        { kty: 'RSA', use: 'sig', alg: 'RS256', kid: 'iam-key-v1', n: 'AQAB-modulus-old', e: 'AQAB' },
    ] as const),
});

describe('JwksController', () => {
    it('publishes the verification keys publicly, cacheable for five minutes', async () => {
        const app = await createApp({ currentPublicKeySet: () => KEY_SET });

        try {
            // No Authorization, no cookie: the key set is public.
            const response = await app.inject({ method: 'GET', url: '/.well-known/jwks.json' });

            expect(response.statusCode).toBe(200);
            expect(response.headers['cache-control']).toBe('public, max-age=300');
            expect(response.headers['content-type']).toContain('application/json');
            expect(response.headers['x-content-type-options']).toBe('nosniff');
            expect(JwksResponseSchema.parse(response.json())).toEqual(KEY_SET);
            expect(Object.keys(response.json().keys[0]).sort()).toEqual(['alg', 'e', 'kid', 'kty', 'n', 'use']);
        } finally {
            await app.close();
        }
    });

    it('serves the snapshot in force at each request, so a trusted reload is visible at once', async () => {
        let current: PublishedKeySet | undefined = KEY_SET;
        const app = await createApp({ currentPublicKeySet: () => current });

        try {
            expect((await app.inject({ method: 'GET', url: '/.well-known/jwks.json' })).json().keys).toHaveLength(2);
            current = { keys: [KEY_SET.keys[0] as PublishedKeySet['keys'][number]] };
            expect((await app.inject({ method: 'GET', url: '/.well-known/jwks.json' })).json().keys).toHaveLength(1);
        } finally {
            await app.close();
        }
    });

    it('answers a generic uncached 503 without a keyring, with a failing source or with an invalid set', async () => {
        const cases: Array<AccessTokenPublicKeySetPort | null> = [
            null,
            { currentPublicKeySet: () => undefined },
            {
                currentPublicKeySet: vi.fn(() => {
                    throw new Error('/secret/path/to/keys.json');
                }),
            },
            { currentPublicKeySet: () => ({ keys: [] }) },
            { currentPublicKeySet: () => ({ keys: [{ ...KEY_SET.keys[0], d: 'private-exponent' }] }) as never },
        ];

        for (const keySet of cases) {
            const app = await createApp(keySet);

            try {
                const response = await app.inject({ method: 'GET', url: '/.well-known/jwks.json' });

                expect(response.statusCode).toBe(503);
                expect(response.body).toBe('The key set is unavailable.');
                expect(response.headers['cache-control']).toBe('no-store');
                expect(response.body).not.toContain('secret');
                expect(response.body).not.toContain('private');
            } finally {
                await app.close();
            }
        }
    });

    it('is read-only', async () => {
        const app = await createApp({ currentPublicKeySet: () => KEY_SET });

        try {
            for (const method of ['POST', 'PUT', 'DELETE'] as const) {
                const response = await app.inject({ method, url: '/.well-known/jwks.json' });

                expect(response.statusCode).toBe(404);
            }
        } finally {
            await app.close();
        }
    });
});

const createApp = async (keySet: AccessTokenPublicKeySetPort | null) => {
    const testingModule = await Test.createTestingModule({
        controllers: [JwksController],
        providers: [{ provide: IAM_DI_TOKENS.ACCESS_TOKEN_PUBLIC_KEY_SET, useValue: keySet }],
    }).compile();
    const app = testingModule.createNestApplication(new FastifyAdapter());
    await app.init();
    await app.getHttpAdapter().getInstance().ready();

    return app.getHttpAdapter().getInstance();
};
