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

export interface CompleteLogtoAuthorizationCallbackCommand {
    readonly state: string;
    readonly browserBindingToken: string;
    /** Logto's authorization-response `iss` parameter, checked against the consumed transaction. */
    readonly authorizationResponseIssuer: string;
    readonly code?: string;
    /** Provider error is only a signal; its text is never reflected or logged. */
    readonly providerError?: true;
}

export interface CompleteLogtoAuthorizationCallbackConfiguration {
    readonly issuer: string;
    readonly clientId: string;
    readonly redirectUri: string;
    /** Exact, pre-authorized OIDC subject; never inferred from a display name or email. */
    readonly expectedSubject: string;
}

export class LogtoAuthorizationCallbackError extends Error {
    constructor() {
        super('The Logto authorization callback could not be completed.');
        this.name = 'LogtoAuthorizationCallbackError';
    }
}

/** Consumes a browser-bound OIDC transaction, verifies provider evidence, then performs the one-time bootstrap. */
export class CompleteLogtoAuthorizationCallbackService {
    constructor(
        private readonly configuration: CompleteLogtoAuthorizationCallbackConfiguration,
        private readonly transactions: OidcLoginTransactionPort,
        private readonly codeExchange: OidcAuthorizationCodeExchangePort,
        private readonly authenticationEvidence: AuthenticationEvidencePort,
        private readonly bootstrap: BootstrapFirstPlatformOperatorService,
        private readonly clock: ClockPort
    ) {}

    async execute(command: CompleteLogtoAuthorizationCallbackCommand): Promise<void> {
        const nowMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
            throw new LogtoAuthorizationCallbackError();
        }

        let transaction;

        try {
            transaction = this.transactions.consume(command.state, command.browserBindingToken, nowMs);
        } catch {
            throw new LogtoAuthorizationCallbackError();
        }

        if (transaction === undefined) {
            throw new LogtoAuthorizationCallbackError();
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
            throw new LogtoAuthorizationCallbackError();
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
            throw new LogtoAuthorizationCallbackError();
        }

        let evidence;

        try {
            evidence = await this.authenticationEvidence.verifyAndMapIdToken(idToken, transaction.nonce);
        } catch {
            throw new LogtoAuthorizationCallbackError();
        }

        if (evidence.issuer !== transaction.issuer) {
            throw new LogtoAuthorizationCallbackError();
        }

        if (evidence.subject !== this.configuration.expectedSubject) {
            throw new LogtoAuthorizationCallbackError();
        }

        try {
            const result = this.bootstrap.execute({ verifiedAuthenticationEvidence: evidence });

            if (result.status !== 'completed') {
                throw new LogtoAuthorizationCallbackError();
            }
        } catch {
            throw new LogtoAuthorizationCallbackError();
        }
    }
}
