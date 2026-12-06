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

import type { AuthenticationEvidencePort } from './AuthenticationEvidencePort';
import type { BootstrapFirstPlatformOperatorService } from '../bootstrap/BootstrapFirstPlatformOperatorService';
import type { ClockPort } from '../ports/ClockPort';
import type { OidcAuthorizationCodeExchangePort } from '../ports/OidcAuthorizationCodeExchangePort';
import type { OidcLoginTransactionPort } from '../ports/OidcLoginTransactionPort';

export interface CompleteKeycloakAuthorizationCallbackCommand {
    readonly state: string;
    readonly browserBindingToken: string;
    /** Keycloak's authorization-response `iss` parameter, checked against the consumed transaction. */
    readonly authorizationResponseIssuer: string;
    readonly code?: string;
    /** Provider error is only a signal; its text is never reflected or logged. */
    readonly providerError?: true;
}

export interface CompleteKeycloakAuthorizationCallbackConfiguration {
    readonly issuer: string;
    readonly clientId: string;
    readonly redirectUri: string;
    /** Exact, pre-authorized OIDC subject; never inferred from a display name or email. */
    readonly expectedSubject: string;
}

export class KeycloakAuthorizationCallbackError extends Error {
    constructor() {
        super('The Keycloak authorization callback could not be completed.');
        this.name = 'KeycloakAuthorizationCallbackError';
    }
}

/** Consumes a browser-bound OIDC transaction, verifies provider evidence, then performs the one-time bootstrap. */
export class CompleteKeycloakAuthorizationCallbackService {
    constructor(
        private readonly configuration: CompleteKeycloakAuthorizationCallbackConfiguration,
        private readonly transactions: OidcLoginTransactionPort,
        private readonly codeExchange: OidcAuthorizationCodeExchangePort,
        private readonly authenticationEvidence: AuthenticationEvidencePort,
        private readonly bootstrap: BootstrapFirstPlatformOperatorService,
        private readonly clock: ClockPort
    ) {}

    async execute(command: CompleteKeycloakAuthorizationCallbackCommand): Promise<void> {
        const nowMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
            throw new KeycloakAuthorizationCallbackError();
        }

        let transaction;

        try {
            transaction = this.transactions.consume(command.state, command.browserBindingToken, nowMs);
        } catch {
            throw new KeycloakAuthorizationCallbackError();
        }

        if (transaction === undefined) {
            throw new KeycloakAuthorizationCallbackError();
        }

        if (
            transaction.issuer !== this.configuration.issuer ||
            transaction.clientId !== this.configuration.clientId ||
            transaction.redirectUri !== this.configuration.redirectUri ||
            command.authorizationResponseIssuer !== transaction.issuer ||
            command.providerError === true ||
            typeof command.code !== 'string' ||
            command.code.length === 0 ||
            command.code.length > 8_192
        ) {
            throw new KeycloakAuthorizationCallbackError();
        }

        let idToken: string;

        try {
            const result = await this.codeExchange.exchange({
                code: command.code,
                codeVerifier: transaction.codeVerifier,
                redirectUri: transaction.redirectUri,
            });
            idToken = result.idToken;
        } catch {
            throw new KeycloakAuthorizationCallbackError();
        }

        let evidence;

        try {
            evidence = await this.authenticationEvidence.verifyAndMapIdToken(idToken, transaction.nonce);
        } catch {
            throw new KeycloakAuthorizationCallbackError();
        }

        if (evidence.issuer !== transaction.issuer) {
            throw new KeycloakAuthorizationCallbackError();
        }

        if (evidence.subject !== this.configuration.expectedSubject) {
            throw new KeycloakAuthorizationCallbackError();
        }

        try {
            const result = this.bootstrap.execute({ verifiedAuthenticationEvidence: evidence });

            if (result.status !== 'completed') {
                throw new KeycloakAuthorizationCallbackError();
            }
        } catch {
            throw new KeycloakAuthorizationCallbackError();
        }
    }
}
