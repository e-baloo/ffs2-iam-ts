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
import type { BootstrapFirstPlatformOperatorService } from '../bootstrap/BootstrapFirstPlatformOperatorService';
import type { ClockPort } from '../ports/ClockPort';
import type { OidcAuthorizationCodeExchangeRequest } from '../ports/OidcAuthorizationCodeExchangePort';
import { StartKeycloakAuthorizationService } from './StartKeycloakAuthorizationService';
import {
    CompleteKeycloakAuthorizationCallbackService,
    KeycloakAuthorizationCallbackError,
} from './CompleteKeycloakAuthorizationCallbackService';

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
const verifiedEvidence = Object.freeze({
    issuer: configuration.issuer,
    subject: 'verified-subject',
    proof: Object.freeze({ version: 1 as const, method: 'webauthn' as const, uv: true as const, authenticated_at_ms: NOW_MS }),
    timestampPrecisionMs: 1_000,
});

describe('CompleteKeycloakAuthorizationCallbackService', () => {
    it('consumes the browser-bound transaction once, exchanges PKCE, verifies nonce evidence, and bootstraps', async () => {
        const fixture = createFixture();
        const state = fixture.authorizationUrl.searchParams.get('state') as string;
        const command = createCallbackCommand(state, fixture.started.browserBindingToken);

        await expect(fixture.service.execute(command)).resolves.toBeUndefined();
        const exchangeCall = fixture.codeExchange.exchange.mock.calls[0]?.[0];

        expect(exchangeCall).toMatchObject({ code: 'synthetic-one-time-code', redirectUri: configuration.redirectUri });
        expect(exchangeCall?.codeVerifier).toMatch(/^[A-Za-z0-9._~-]{43,128}$/);
        expect(createHash('sha256').update(exchangeCall?.codeVerifier ?? '', 'utf8').digest('base64url')).toBe(
            fixture.authorizationUrl.searchParams.get('code_challenge')
        );
        expect(fixture.authenticationEvidence.verifyAndMapIdToken).toHaveBeenCalledWith(
            'synthetic-id-token',
            fixture.authorizationUrl.searchParams.get('nonce')
        );
        expect(fixture.bootstrap.execute).toHaveBeenCalledWith({ verifiedAuthenticationEvidence: verifiedEvidence });

        await expect(fixture.service.execute(command)).rejects.toBeInstanceOf(KeycloakAuthorizationCallbackError);
        expect(fixture.codeExchange.exchange).toHaveBeenCalledOnce();
        expect(fixture.bootstrap.execute).toHaveBeenCalledOnce();
    });

    it('does not consume state for a wrong browser binding, then accepts the matching binding', async () => {
        const fixture = createFixture();
        const state = fixture.authorizationUrl.searchParams.get('state') as string;
        const wrongBinding = `A${fixture.started.browserBindingToken.slice(1)}`;

        await expect(fixture.service.execute(createCallbackCommand(state, wrongBinding))).rejects.toBeInstanceOf(
            KeycloakAuthorizationCallbackError
        );
        expect(fixture.codeExchange.exchange).not.toHaveBeenCalled();

        await expect(
            fixture.service.execute(createCallbackCommand(state, fixture.started.browserBindingToken))
        ).resolves.toBeUndefined();
    });

    it('rejects a callback at the transaction expiry boundary before exchanging its code', async () => {
        const fixture = createFixture();
        const state = fixture.authorizationUrl.searchParams.get('state') as string;
        fixture.setNowSeconds(fixture.started.expiresAtMs / 1_000);

        await expect(
            fixture.service.execute(createCallbackCommand(state, fixture.started.browserBindingToken))
        ).rejects.toBeInstanceOf(KeycloakAuthorizationCallbackError);
        expect(fixture.codeExchange.exchange).not.toHaveBeenCalled();
    });

    it('consumes but does not exchange provider errors or callbacks with a wrong response issuer', async () => {
        const providerErrorFixture = createFixture();
        const providerErrorState = providerErrorFixture.authorizationUrl.searchParams.get('state') as string;

        await expect(
            providerErrorFixture.service.execute({
                state: providerErrorState,
                browserBindingToken: providerErrorFixture.started.browserBindingToken,
                authorizationResponseIssuer: configuration.issuer,
                providerError: true,
            })
        ).rejects.toBeInstanceOf(KeycloakAuthorizationCallbackError);
        expect(providerErrorFixture.codeExchange.exchange).not.toHaveBeenCalled();

        const wrongIssuerFixture = createFixture();
        const wrongIssuerState = wrongIssuerFixture.authorizationUrl.searchParams.get('state') as string;

        await expect(
            wrongIssuerFixture.service.execute({
                ...createCallbackCommand(wrongIssuerState, wrongIssuerFixture.started.browserBindingToken),
                authorizationResponseIssuer: 'https://attacker.example.test/oidc',
            })
        ).rejects.toBeInstanceOf(KeycloakAuthorizationCallbackError);
        expect(wrongIssuerFixture.codeExchange.exchange).not.toHaveBeenCalled();
    });

    it('returns generic failures for exchange, evidence and bootstrap failures without echoing credentials', async () => {
        const failedExchangeFixture = createFixture({ exchangeFailure: new Error('provider included synthetic code details') });
        const state = failedExchangeFixture.authorizationUrl.searchParams.get('state') as string;

        await expect(
            failedExchangeFixture.service.execute(createCallbackCommand(state, failedExchangeFixture.started.browserBindingToken))
        ).rejects.toMatchObject({
            name: 'KeycloakAuthorizationCallbackError',
            message: expect.not.stringContaining('synthetic-one-time-code'),
        });
        expect(failedExchangeFixture.authenticationEvidence.verifyAndMapIdToken).not.toHaveBeenCalled();

        const failedEvidenceFixture = createFixture({ evidenceFailure: new Error('synthetic token details') });
        const evidenceState = failedEvidenceFixture.authorizationUrl.searchParams.get('state') as string;

        await expect(
            failedEvidenceFixture.service.execute(createCallbackCommand(evidenceState, failedEvidenceFixture.started.browserBindingToken))
        ).rejects.toMatchObject({ name: 'KeycloakAuthorizationCallbackError' });
        expect(failedEvidenceFixture.bootstrap.execute).not.toHaveBeenCalled();

        const failedBootstrapFixture = createFixture({ bootstrapFailure: new Error('synthetic identity detail') });
        const bootstrapState = failedBootstrapFixture.authorizationUrl.searchParams.get('state') as string;

        await expect(
            failedBootstrapFixture.service.execute(
                createCallbackCommand(bootstrapState, failedBootstrapFixture.started.browserBindingToken)
            )
        ).rejects.toMatchObject({ name: 'KeycloakAuthorizationCallbackError' });

        const deniedBootstrapFixture = createFixture({ bootstrapDenied: true });
        const deniedState = deniedBootstrapFixture.authorizationUrl.searchParams.get('state') as string;

        await expect(
            deniedBootstrapFixture.service.execute(
                createCallbackCommand(deniedState, deniedBootstrapFixture.started.browserBindingToken)
            )
        ).rejects.toBeInstanceOf(KeycloakAuthorizationCallbackError);
    });

    it('does not bootstrap if verified evidence carries a different issuer', async () => {
        const fixture = createFixture({ evidenceIssuer: 'https://attacker.example.test/oidc' });
        const state = fixture.authorizationUrl.searchParams.get('state') as string;

        await expect(
            fixture.service.execute(createCallbackCommand(state, fixture.started.browserBindingToken))
        ).rejects.toBeInstanceOf(KeycloakAuthorizationCallbackError);
        expect(fixture.bootstrap.execute).not.toHaveBeenCalled();
    });

    it('does not grant bootstrap to another Keycloak account, even with valid passkey evidence', async () => {
        const fixture = createFixture({ evidenceSubject: 'another-valid-keycloak-subject' });
        const state = fixture.authorizationUrl.searchParams.get('state') as string;

        await expect(
            fixture.service.execute(createCallbackCommand(state, fixture.started.browserBindingToken))
        ).rejects.toBeInstanceOf(KeycloakAuthorizationCallbackError);
        expect(fixture.bootstrap.execute).not.toHaveBeenCalled();
    });
});

const createCallbackCommand = (state: string, browserBindingToken: string) => ({
    state,
    browserBindingToken,
    authorizationResponseIssuer: configuration.issuer,
    code: 'synthetic-one-time-code',
});

const createFixture = (options: {
    readonly exchangeFailure?: Error;
    readonly evidenceFailure?: Error;
    readonly bootstrapFailure?: Error;
    readonly bootstrapDenied?: boolean;
    readonly evidenceIssuer?: string;
    readonly evidenceSubject?: string;
} = {}) => {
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

            return { idToken: 'synthetic-id-token' };
        }),
    };
    const authenticationEvidence = {
        verifyAndMapIdToken: vi.fn(async () => {
            if (options.evidenceFailure !== undefined) {
                throw options.evidenceFailure;
            }

            return {
                ...verifiedEvidence,
                issuer: options.evidenceIssuer ?? verifiedEvidence.issuer,
                subject: options.evidenceSubject ?? verifiedEvidence.subject,
            };
        }),
    };
    const bootstrap = {
        execute: vi.fn(() => {
            if (options.bootstrapFailure !== undefined) {
                throw options.bootstrapFailure;
            }

            return options.bootstrapDenied === true
                ? { status: 'denied', reasonCode: 'bootstrap-already-completed', auditPersisted: true }
                : { status: 'completed', value: { userId: 'synthetic-user' } };
        }),
    };
    const service = new CompleteKeycloakAuthorizationCallbackService(
        {
            issuer: configuration.issuer,
            clientId: configuration.clientId,
            redirectUri: configuration.redirectUri,
            expectedSubject: verifiedEvidence.subject,
        },
        transactions,
        codeExchange,
        authenticationEvidence,
        bootstrap as unknown as BootstrapFirstPlatformOperatorService,
        clock
    );

    return {
        started,
        authorizationUrl,
        service,
        codeExchange,
        authenticationEvidence,
        bootstrap,
        setNowSeconds: (nowSeconds: number) => {
            time.nowSeconds = nowSeconds;
        },
    };
};
