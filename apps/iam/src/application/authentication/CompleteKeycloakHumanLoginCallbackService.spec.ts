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
import { describe, expect, it, vi } from 'vitest';
import { InMemoryOidcLoginTransactionAdapter } from '../../adapters/outbound/oidc/InMemoryOidcLoginTransactionAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import type { ClockPort } from '../ports/ClockPort';
import { OidcProviderUnavailableError } from '../ports/OidcProviderUnavailableError';
import type { OidcAuthorizationCodeExchangeRequest } from '../ports/OidcAuthorizationCodeExchangePort';
import { ResolveExistingUserForLoginService } from '../identities/ResolveExistingUserForLoginService';
import { StartKeycloakAuthorizationService } from './StartKeycloakAuthorizationService';
import {
    CompleteKeycloakHumanLoginCallbackService,
    KeycloakHumanLoginCallbackError,
} from './CompleteKeycloakHumanLoginCallbackService';

const NOW_SECONDS = 1_800_000_000;
const NOW_MS = NOW_SECONDS * 1_000;
const configuration = Object.freeze({
    connectionId: 'keycloak-customer-login',
    issuer: 'http://localhost:19401/oidc',
    clientId: 'iam-local-confidential-client',
    authorizationEndpoint: 'http://localhost:19401/oidc/auth',
    redirectUri: 'https://localhost:8443/auth/oidc/callback',
    allowInsecureLocalhost: true,
    clockUncertaintyMs: 1_000,
});
const verifiedEvidence = Object.freeze({
    issuer: configuration.issuer,
    subject: 'verified-subject',
    proof: Object.freeze({ version: 1 as const, method: 'webauthn' as const, uv: true as const, authenticated_at_ms: NOW_MS }),
    timestampPrecisionMs: 1_000,
});

describe('CompleteKeycloakHumanLoginCallbackService', () => {
    it('consumes one browser-bound transaction, verifies OIDC evidence, and resolves the exact existing identity', async () => {
        const fixture = createFixture({ userId: 'user-existing-1', status: 'active' });
        const state = fixture.authorizationUrl.searchParams.get('state') as string;
        const result = await fixture.service.execute(createCallbackCommand(state, fixture.started.browserBindingToken));
        const exchangeCall = fixture.codeExchange.exchange.mock.calls[0]?.[0];

        expect(result).toEqual({
            connectionId: configuration.connectionId,
            userId: 'user-existing-1',
            userSecurityEpoch: 0,
            verifiedAuthenticationEvidence: verifiedEvidence,
        });
        expect(exchangeCall).toMatchObject({ code: 'synthetic-one-time-code', redirectUri: configuration.redirectUri });
        expect(exchangeCall?.codeVerifier).toMatch(/^[A-Za-z0-9._~-]{43,128}$/);
        expect(createHash('sha256').update(exchangeCall?.codeVerifier ?? '', 'utf8').digest('base64url')).toBe(
            fixture.authorizationUrl.searchParams.get('code_challenge')
        );
        expect(fixture.authenticationEvidence.verifyAndMapIdToken).toHaveBeenCalledWith(
            'synthetic-id-token',
            fixture.authorizationUrl.searchParams.get('nonce')
        );
        expect(fixture.findUserIdByExternalIdentity).toHaveBeenCalledExactlyOnceWith(
            verifiedEvidence.issuer,
            verifiedEvidence.subject
        );

        await expect(
            fixture.service.execute(createCallbackCommand(state, fixture.started.browserBindingToken))
        ).rejects.toBeInstanceOf(KeycloakHumanLoginCallbackError);
        expect(fixture.codeExchange.exchange).toHaveBeenCalledOnce();
    });

    it('does not consume state for a wrong browser binding, then accepts the matching binding', async () => {
        const fixture = createFixture({ userId: 'user-existing-1', status: 'active' });
        const state = fixture.authorizationUrl.searchParams.get('state') as string;
        const replacementFirstCharacter = fixture.started.browserBindingToken.charAt(0) === 'A' ? 'B' : 'A';
        const wrongBinding = `${replacementFirstCharacter}${fixture.started.browserBindingToken.slice(1)}`;

        await expect(fixture.service.execute(createCallbackCommand(state, wrongBinding))).rejects.toBeInstanceOf(
            KeycloakHumanLoginCallbackError
        );
        expect(fixture.codeExchange.exchange).not.toHaveBeenCalled();

        await expect(
            fixture.service.execute(createCallbackCommand(state, fixture.started.browserBindingToken))
        ).resolves.toMatchObject({ userId: 'user-existing-1' });
    });

    it('rejects a callback at the transaction expiry boundary before exchanging its code', async () => {
        const fixture = createFixture({ userId: 'user-existing-1', status: 'active' });
        const state = fixture.authorizationUrl.searchParams.get('state') as string;
        fixture.setNowSeconds(fixture.started.expiresAtMs / 1_000);

        await expect(
            fixture.service.execute(createCallbackCommand(state, fixture.started.browserBindingToken))
        ).rejects.toBeInstanceOf(KeycloakHumanLoginCallbackError);
        expect(fixture.codeExchange.exchange).not.toHaveBeenCalled();
    });

    it('rechecks proof freshness after token exchange and before resolving the existing User', async () => {
        const fixture = createFixture({
            userId: 'user-existing-1',
            status: 'active',
            exchangeDelaySeconds: 299,
        });
        const state = fixture.authorizationUrl.searchParams.get('state') as string;

        await expect(
            fixture.service.execute(createCallbackCommand(state, fixture.started.browserBindingToken))
        ).rejects.toBeInstanceOf(KeycloakHumanLoginCallbackError);
        expect(fixture.codeExchange.exchange).toHaveBeenCalledOnce();
        expect(fixture.authenticationEvidence.verifyAndMapIdToken).toHaveBeenCalledOnce();
        expect(fixture.findUserIdByExternalIdentity).not.toHaveBeenCalled();
    });

    it('accepts proof at the last whole-second age within configured clock and auth_time uncertainty', async () => {
        const fixture = createFixture({
            userId: 'user-existing-1',
            status: 'active',
            exchangeDelaySeconds: 298,
        });
        const state = fixture.authorizationUrl.searchParams.get('state') as string;

        await expect(
            fixture.service.execute(createCallbackCommand(state, fixture.started.browserBindingToken))
        ).resolves.toMatchObject({ userId: 'user-existing-1' });
        expect(fixture.findUserIdByExternalIdentity).toHaveBeenCalledExactlyOnceWith(
            verifiedEvidence.issuer,
            verifiedEvidence.subject
        );
    });

    it.each([
        { userId: undefined, status: undefined },
        { userId: 'user-existing-1', status: 'suspended' as const },
        { userId: 'user-existing-1', status: 'deleted' as const },
    ])('rejects unknown or inactive identities with the same generic callback error', async input => {
        const fixture = createFixture(input);
        const state = fixture.authorizationUrl.searchParams.get('state') as string;

        await expect(
            fixture.service.execute(createCallbackCommand(state, fixture.started.browserBindingToken))
        ).rejects.toMatchObject({
            name: 'KeycloakHumanLoginCallbackError',
            message: 'The Keycloak human login callback could not be completed.',
        });
        expect(fixture.findUserIdByExternalIdentity).toHaveBeenCalledOnce();
    });

    it('consumes but does not exchange provider errors or callbacks with a wrong response issuer', async () => {
        const providerErrorFixture = createFixture({ userId: 'user-existing-1', status: 'active' });
        const providerErrorState = providerErrorFixture.authorizationUrl.searchParams.get('state') as string;

        await expect(
            providerErrorFixture.service.execute({
                state: providerErrorState,
                browserBindingToken: providerErrorFixture.started.browserBindingToken,
                authorizationResponseIssuer: configuration.issuer,
                providerError: true,
            })
        ).rejects.toBeInstanceOf(KeycloakHumanLoginCallbackError);
        expect(providerErrorFixture.codeExchange.exchange).not.toHaveBeenCalled();

        const wrongIssuerFixture = createFixture({ userId: 'user-existing-1', status: 'active' });
        const wrongIssuerState = wrongIssuerFixture.authorizationUrl.searchParams.get('state') as string;

        await expect(
            wrongIssuerFixture.service.execute({
                ...createCallbackCommand(wrongIssuerState, wrongIssuerFixture.started.browserBindingToken),
                authorizationResponseIssuer: 'https://attacker.example.test/oidc',
            })
        ).rejects.toBeInstanceOf(KeycloakHumanLoginCallbackError);
        expect(wrongIssuerFixture.codeExchange.exchange).not.toHaveBeenCalled();
    });

    it('rejects mismatched evidence issuer and hides provider details on exchange or verification failure', async () => {
        const mismatchedIssuerFixture = createFixture({
            userId: 'user-existing-1',
            status: 'active',
            evidenceIssuer: 'https://attacker.example.test/oidc',
        });
        const mismatchedState = mismatchedIssuerFixture.authorizationUrl.searchParams.get('state') as string;

        await expect(
            mismatchedIssuerFixture.service.execute(
                createCallbackCommand(mismatchedState, mismatchedIssuerFixture.started.browserBindingToken)
            )
        ).rejects.toBeInstanceOf(KeycloakHumanLoginCallbackError);
        expect(mismatchedIssuerFixture.findUserIdByExternalIdentity).not.toHaveBeenCalled();

        for (const options of [
            { exchangeFailure: new Error('synthetic authorization code details') },
            { evidenceFailure: new Error('synthetic token details') },
        ]) {
            const fixture = createFixture({ userId: 'user-existing-1', status: 'active', ...options });
            const state = fixture.authorizationUrl.searchParams.get('state') as string;

            await expect(
                fixture.service.execute(createCallbackCommand(state, fixture.started.browserBindingToken))
            ).rejects.toMatchObject({
                name: 'KeycloakHumanLoginCallbackError',
                message: expect.not.stringContaining('synthetic'),
            });
            expect(fixture.findUserIdByExternalIdentity).not.toHaveBeenCalled();
        }
    });

    it('lets a provider outage during the code exchange or key retrieval surface as such, after consuming the transaction', async () => {
        for (const options of [
            { exchangeFailure: new OidcProviderUnavailableError() },
            { evidenceFailure: new OidcProviderUnavailableError() },
        ]) {
            const fixture = createFixture({ userId: 'user-existing-1', status: 'active', ...options });
            const state = fixture.authorizationUrl.searchParams.get('state') as string;
            const command = createCallbackCommand(state, fixture.started.browserBindingToken);

            await expect(fixture.service.execute(command)).rejects.toBeInstanceOf(OidcProviderUnavailableError);
            expect(fixture.findUserIdByExternalIdentity).not.toHaveBeenCalled();
            // The one-time code is spent, so the same callback is no longer replayable.
            await expect(fixture.service.execute(command)).rejects.toBeInstanceOf(KeycloakHumanLoginCallbackError);
        }
    });
});

const createCallbackCommand = (state: string, browserBindingToken: string) => ({
    state,
    browserBindingToken,
    authorizationResponseIssuer: configuration.issuer,
    code: 'synthetic-one-time-code',
});

const createFixture = (options: {
    readonly userId: string | undefined;
    readonly status: 'active' | 'suspended' | 'deleted' | undefined;
    readonly exchangeFailure?: Error;
    readonly exchangeDelaySeconds?: number;
    readonly evidenceFailure?: Error;
    readonly evidenceIssuer?: string;
}) => {
    const transactions = new InMemoryOidcLoginTransactionAdapter(10);
    const time = { nowSeconds: NOW_SECONDS };
    const clock: ClockPort = { now: () => parseUnixTimestampSeconds(time.nowSeconds) };
    const startService = new StartKeycloakAuthorizationService(configuration, transactions, clock);
    const started = startService.execute();
    const authorizationUrl = new URL(started.authorizationUrl);
    const codeExchange = {
        exchange: vi.fn(async (_request: OidcAuthorizationCodeExchangeRequest) => {
            if (options.exchangeFailure !== undefined) {
                throw options.exchangeFailure;
            }

            time.nowSeconds += options.exchangeDelaySeconds ?? 0;

            return { idToken: 'synthetic-id-token' };
        }),
    };
    const authenticationEvidence = {
        verifyAndMapIdToken: vi.fn(async () => {
            if (options.evidenceFailure !== undefined) {
                throw options.evidenceFailure;
            }

            return { ...verifiedEvidence, issuer: options.evidenceIssuer ?? verifiedEvidence.issuer };
        }),
    };
    const findUserIdByExternalIdentity = vi.fn(() => options.userId);
    const findUserStatus = vi.fn(() => options.status);
    const findUserSecurityEpoch = vi.fn(() => 0);
    const resolveExistingUser = new ResolveExistingUserForLoginService({
        runInTransaction: operation =>
            operation({
                identities: { findUserIdByExternalIdentity, findUserStatus, findUserSecurityEpoch },
            } as never),
    });
    const service = new CompleteKeycloakHumanLoginCallbackService(
        {
            connectionId: configuration.connectionId,
            issuer: configuration.issuer,
            clientId: configuration.clientId,
            redirectUri: configuration.redirectUri,
            clockUncertaintyMs: configuration.clockUncertaintyMs,
        },
        transactions,
        codeExchange,
        authenticationEvidence,
        resolveExistingUser,
        clock,
    );

    return {
        started,
        authorizationUrl,
        service,
        codeExchange,
        authenticationEvidence,
        findUserIdByExternalIdentity,
        setNowSeconds: (nowSeconds: number) => {
            time.nowSeconds = nowSeconds;
        },
    };
};
