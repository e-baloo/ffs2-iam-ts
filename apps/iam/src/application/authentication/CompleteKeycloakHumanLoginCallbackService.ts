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

import type { AuthenticationEvidencePort, VerifiedAuthenticationEvidence } from './AuthenticationEvidencePort';
import { isAuthenticationProofFreshAt } from './AuthenticationProof';
import type { ClockPort } from '../ports/ClockPort';
import type { OidcAuthorizationCodeExchangePort } from '../ports/OidcAuthorizationCodeExchangePort';
import type { OidcLoginTransactionPort } from '../ports/OidcLoginTransactionPort';
import { OidcProviderUnavailableError } from '../ports/OidcProviderUnavailableError';
import type {
    ExistingUserForLoginResolution,
    ResolveExistingUserForLoginService,
} from '../identities/ResolveExistingUserForLoginService';

export type CompleteKeycloakHumanLoginCallbackCommand = {
    readonly state: string;
    readonly browserBindingToken: string;
    /** Keycloak's authorization-response `iss` parameter, checked against the consumed transaction. */
    readonly authorizationResponseIssuer: string;
    readonly code?: string;
    /** Provider error is only a signal; its text is never reflected or logged. */
    readonly providerError?: true;
};

export type CompleteKeycloakHumanLoginCallbackConfiguration = {
    readonly connectionId: string;
    readonly issuer: string;
    readonly clientId: string;
    readonly redirectUri: string;
    readonly clockUncertaintyMs: number;
};

export type CompletedKeycloakHumanLogin = {
    readonly connectionId: string;
    readonly userId: string;
    /** Snapshot rechecked when a selection context is created. */
    readonly userSecurityEpoch: number;
    readonly verifiedAuthenticationEvidence: VerifiedAuthenticationEvidence;
};

export class KeycloakHumanLoginCallbackError extends Error {
    constructor() {
        super('The Keycloak human login callback could not be completed.');
        this.name = 'KeycloakHumanLoginCallbackError';
    }
}

/**
 * Completes an ordinary OIDC login for an already provisioned active User.
 * This service intentionally does not provision identities, choose a customer,
 * create a selection ticket or session, or issue IAM credentials.
 */
export class CompleteKeycloakHumanLoginCallbackService {
    constructor(
        private readonly configuration: CompleteKeycloakHumanLoginCallbackConfiguration,
        private readonly transactions: OidcLoginTransactionPort,
        private readonly codeExchange: OidcAuthorizationCodeExchangePort,
        private readonly authenticationEvidence: AuthenticationEvidencePort,
        private readonly resolveExistingUser: Pick<ResolveExistingUserForLoginService, 'execute'>,
        private readonly clock: ClockPort
    ) {}

    async execute(command: CompleteKeycloakHumanLoginCallbackCommand): Promise<CompletedKeycloakHumanLogin> {
        const nowMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
            throw new KeycloakHumanLoginCallbackError();
        }

        let transaction;

        try {
            transaction = this.transactions.consume(command.state, command.browserBindingToken, nowMs);
        } catch {
            throw new KeycloakHumanLoginCallbackError();
        }

        if (transaction === undefined) {
            throw new KeycloakHumanLoginCallbackError();
        }

        if (
            transaction.connectionId !== this.configuration.connectionId ||
            transaction.issuer !== this.configuration.issuer ||
            transaction.clientId !== this.configuration.clientId ||
            transaction.redirectUri !== this.configuration.redirectUri ||
            command.authorizationResponseIssuer !== transaction.issuer ||
            command.providerError === true ||
            typeof command.code !== 'string' ||
            command.code.length === 0 ||
            command.code.length > 8_192
        ) {
            throw new KeycloakHumanLoginCallbackError();
        }

        let idToken: string;

        try {
            const result = await this.codeExchange.exchange({
                code: command.code,
                codeVerifier: transaction.codeVerifier,
                redirectUri: transaction.redirectUri,
            });
            idToken = result.idToken;
        } catch (error) {
            throw error instanceof OidcProviderUnavailableError ? error : new KeycloakHumanLoginCallbackError();
        }

        let evidence: VerifiedAuthenticationEvidence;

        try {
            evidence = await this.authenticationEvidence.verifyAndMapIdToken(idToken, transaction.nonce);
        } catch (error) {
            throw error instanceof OidcProviderUnavailableError ? error : new KeycloakHumanLoginCallbackError();
        }

        if (evidence.issuer !== transaction.issuer) {
            throw new KeycloakHumanLoginCallbackError();
        }

        let evidenceCheckedAtMs: number;

        try {
            evidenceCheckedAtMs = this.clock.now() * 1_000;
        } catch {
            throw new KeycloakHumanLoginCallbackError();
        }

        if (
            !Number.isSafeInteger(evidenceCheckedAtMs) ||
            evidenceCheckedAtMs < 0 ||
            !isAuthenticationProofFreshAt(evidence.proof, evidenceCheckedAtMs, {
                clockUncertaintyMs: this.configuration.clockUncertaintyMs,
                timestampPrecisionMs: evidence.timestampPrecisionMs,
            })
        ) {
            throw new KeycloakHumanLoginCallbackError();
        }

        let resolution: ExistingUserForLoginResolution;

        try {
            resolution = this.resolveExistingUser.execute({ verifiedAuthenticationEvidence: evidence });
        } catch {
            throw new KeycloakHumanLoginCallbackError();
        }

        if (resolution.status !== 'resolved') {
            throw new KeycloakHumanLoginCallbackError();
        }

        return Object.freeze({
            connectionId: transaction.connectionId,
            userId: resolution.userId,
            userSecurityEpoch: resolution.userSecurityEpoch,
            verifiedAuthenticationEvidence: Object.freeze({
                ...evidence,
                proof: Object.freeze({ ...evidence.proof }),
            }),
        });
    }
}
