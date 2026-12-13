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

import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { InMemoryOidcLoginTransactionAdapter, OidcLoginTransactionCapacityError } from '../../adapters/outbound/oidc/InMemoryOidcLoginTransactionAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import type { ClockPort } from '../ports/ClockPort';
import { OIDC_LOGIN_TRANSACTION_TTL_MS, StartKeycloakAuthorizationService } from './StartKeycloakAuthorizationService';

const NOW_SECONDS = 1_800_000_000;
const NOW_MS = NOW_SECONDS * 1_000;
const configuration = Object.freeze({
    connectionId: 'keycloak-local',
    issuer: 'http://localhost:19401/oidc',
    clientId: 'iam-local-confidential-client',
    authorizationEndpoint: 'http://localhost:19401/oidc/auth',
    redirectUri: 'https://localhost:8443/auth/oidc/callback',
    allowInsecureLocalhost: true,
});

const clock: ClockPort = { now: () => parseUnixTimestampSeconds(NOW_SECONDS) };

describe('StartKeycloakAuthorizationService', () => {
    it('starts a Keycloak Authorization Code request with state, nonce, S256 PKCE and a browser binding', () => {
        const transactions = new InMemoryOidcLoginTransactionAdapter(10);
        const result = createService(transactions).execute();
        const authorizationUrl = new URL(result.authorizationUrl);

        expect(authorizationUrl.origin).toBe('http://localhost:19401');
        expect(authorizationUrl.pathname).toBe('/oidc/auth');
        expect(authorizationUrl.searchParams.get('client_id')).toBe(configuration.clientId);
        expect(authorizationUrl.searchParams.get('redirect_uri')).toBe(configuration.redirectUri);
        expect(authorizationUrl.searchParams.get('response_type')).toBe('code');
        expect(authorizationUrl.searchParams.get('scope')).toBe('openid');
        expect(authorizationUrl.searchParams.has('acr_values')).toBe(false);
        expect(authorizationUrl.searchParams.get('prompt')).toBe('login');
        expect(authorizationUrl.searchParams.get('max_age')).toBe('0');
        expect(authorizationUrl.searchParams.get('code_challenge_method')).toBe('S256');
        expect(authorizationUrl.searchParams.has('code_verifier')).toBe(false);
        expect(authorizationUrl.searchParams.has('client_secret')).toBe(false);
        expect(result.expiresAtMs).toBe(NOW_MS + OIDC_LOGIN_TRANSACTION_TTL_MS);
        expect(result.browserBindingToken).toMatch(/^[A-Za-z0-9_-]{43}$/);

        const state = authorizationUrl.searchParams.get('state');
        expect(state).toMatch(/^[A-Za-z0-9_-]{43}$/);
        expect(state).not.toBe(result.browserBindingToken);

        const consumed = transactions.consume(state as string, result.browserBindingToken, NOW_MS + 1);
        expect(consumed).toMatchObject({
            connectionId: configuration.connectionId,
            issuer: configuration.issuer,
            clientId: configuration.clientId,
            redirectUri: configuration.redirectUri,
            createdAtMs: NOW_MS,
            expiresAtMs: result.expiresAtMs,
        });
        expect(authorizationUrl.searchParams.get('nonce')).toBe(consumed?.nonce);
        expect(authorizationUrl.searchParams.get('code_challenge')).toBe(
            createHash('sha256').update(consumed?.codeVerifier ?? '', 'utf8').digest('base64url')
        );
        expect(transactions.consume(state as string, result.browserBindingToken, NOW_MS + 2)).toBeUndefined();
    });

    it('does not consume a state with the wrong browser binding, but consumes it once with the right binding', () => {
        const transactions = new InMemoryOidcLoginTransactionAdapter(10);
        const result = createService(transactions).execute();
        const state = new URL(result.authorizationUrl).searchParams.get('state') as string;
        const lastCharacter = result.browserBindingToken.at(-1);
        const wrongBinding = `${result.browserBindingToken.slice(0, -1)}${lastCharacter === 'A' ? 'B' : 'A'}`;

        expect(transactions.consume(state, wrongBinding, NOW_MS + 1)).toBeUndefined();
        expect(transactions.consume(state, result.browserBindingToken, NOW_MS + 1)).toBeDefined();
        expect(transactions.consume(state, result.browserBindingToken, NOW_MS + 2)).toBeUndefined();
    });

    it('rejects expired transactions and bounds outstanding state', () => {
        const transactions = new InMemoryOidcLoginTransactionAdapter(1);
        const first = createService(transactions).execute();

        expect(() => createService(transactions).execute()).toThrow(OidcLoginTransactionCapacityError);

        const firstState = new URL(first.authorizationUrl).searchParams.get('state') as string;
        expect(
            transactions.consume(
                firstState,
                first.browserBindingToken,
                first.expiresAtMs
            )
        ).toBeUndefined();

        expect(() => createService(transactions).execute()).not.toThrow();
    });

    it('rejects untrusted HTTP providers and cross-origin authorization endpoints', () => {
        expect(
            () =>
                new StartKeycloakAuthorizationService(
                    { ...configuration, issuer: 'http://keycloak.example.test/oidc' },
                    new InMemoryOidcLoginTransactionAdapter(10),
                    clock
                )
        ).toThrow(/canonical trusted URLs/);

        expect(
            () =>
                new StartKeycloakAuthorizationService(
                    { ...configuration, authorizationEndpoint: 'https://attacker.example.test/auth' },
                    new InMemoryOidcLoginTransactionAdapter(10),
                    clock
                )
        ).toThrow(/canonical trusted URLs/);
    });
});

const createService = (transactions: InMemoryOidcLoginTransactionAdapter): StartKeycloakAuthorizationService =>
    new StartKeycloakAuthorizationService(configuration, transactions, clock);
