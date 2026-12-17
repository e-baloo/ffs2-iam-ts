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

import { isAuthenticationProofFreshAt } from '../authentication/AuthenticationProof';
import { resolveAuthenticatedCustomerPrincipal } from '../authentication/AuthenticateCustomerAccessTokenService';
import type { ClockPort } from '../ports/ClockPort';
import type { CustomerAccessTokenVerifierPort } from '../ports/CustomerAccessTokenPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { OperatorAccessTokenVerifierPort } from '../ports/OperatorAccessTokenPort';
import { resolveAuthenticatedOperatorPrincipal } from '../operator-sessions/AuthenticateOperatorAccessTokenService';
import type { AuthenticatedPlatformOperatorPrincipal } from './PlatformOperatorRecentProof';

export type AuthorizePlatformOperatorCommand = Readonly<{
    /** Bearer token from a trusted ingress boundary; never included in the result. */
    accessToken: string;
    /** Sensitive operator effects require phishing-resistant proof younger than five minutes. */
    requireRecentProof: boolean;
}>;

export type PlatformOperatorDenialReason = 'invalid-request' | 'not-operator' | 'recent-proof-required';

export type AuthorizePlatformOperatorResult =
    | Readonly<{ status: 'unauthenticated' }>
    | Readonly<{ status: 'denied'; reason: PlatformOperatorDenialReason }>
    | Readonly<{
          status: 'allowed';
          /**
           * The IAM-authenticated principal, to hand to an operator use case, which re-derives operator authority
           * and proof freshness from its own transaction: this decision is a transport gate, not the final check.
           */
          principal: AuthenticatedPlatformOperatorPrincipal;
      }>;

/**
 * Transport-level decision for an HTTP route reserved to platform operators. The Bearer token is, in order, the
 * global operator access token (ADR-065: a session of their own, no customer) or, until the operator login exists
 * (ADR-064), the customer-bound access token of a customer where the operator holds an active membership. Each is
 * re-derived exactly as for its own session kind (token, session, User epoch, plus the membership for a customer
 * token). On top of that the decision requires an active platform-operator binding and, for a sensitive effect,
 * strictly fresh (`PT5M`) proof, and only on allow records the session activity. The binding grants no customer
 * permission and any customer in the token confers nothing: the target of an operator route comes from the path.
 */
export class AuthorizePlatformOperatorService {
    constructor(
        private readonly accessTokens: CustomerAccessTokenVerifierPort,
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        /** Maximum provider-to-IAM clock uncertainty used by the strict proof freshness predicate. */
        private readonly clockUncertaintyMs: number,
        /** Null or unset disables the global operator token profile; only the customer-token path remains. */
        private readonly operatorAccessTokens?: OperatorAccessTokenVerifierPort | null
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Clock uncertainty is invalid.');
        }
    }

    async execute(command: AuthorizePlatformOperatorCommand): Promise<AuthorizePlatformOperatorResult> {
        if (typeof command?.accessToken !== 'string' || command.accessToken.length === 0) {
            return UNAUTHENTICATED;
        }

        // The profiles have different audiences, so at most one verifier ever accepts a given token.
        const operatorClaims =
            this.operatorAccessTokens == null
                ? undefined
                : await this.operatorAccessTokens.verifyOperatorAccessToken(command.accessToken, this.readNowSeconds());

        if (operatorClaims !== undefined) {
            return this.unitOfWork.runInTransaction(transaction => {
                // Sampled after BEGIN IMMEDIATE so every freshness check uses this serialized transaction's time.
                const nowSeconds = this.readNowSeconds();
                const principal = resolveAuthenticatedOperatorPrincipal(transaction, operatorClaims, nowSeconds);

                return principal === undefined
                    ? UNAUTHENTICATED
                    : this.decide(transaction, principal, nowSeconds, command, () =>
                          transaction.operatorSessions.recordAuthorizedActivity(principal.sessionId, nowSeconds * 1_000).status ===
                          'recorded'
                      );
            });
        }

        const claims = await this.accessTokens.verifyCustomerAccessToken(command.accessToken, this.readNowSeconds());

        if (claims === undefined) {
            return UNAUTHENTICATED;
        }

        return this.unitOfWork.runInTransaction(transaction => {
            const nowSeconds = this.readNowSeconds();
            const principal = resolveAuthenticatedCustomerPrincipal(transaction, claims, nowSeconds);

            return principal === undefined
                ? UNAUTHENTICATED
                : this.decide(transaction, principal, nowSeconds, command, () =>
                      transaction.sessions.recordAuthorizedActivity(principal.sessionId, nowSeconds * 1_000).status === 'recorded'
                  );
        });
    }

    private decide(
        transaction: IamTransactionPort,
        principal: AuthenticatedPlatformOperatorPrincipal,
        nowSeconds: number,
        command: AuthorizePlatformOperatorCommand,
        recordActivity: () => boolean
    ): AuthorizePlatformOperatorResult {
        if (typeof command.requireRecentProof !== 'boolean') {
            return deny('invalid-request');
        }

        if (transaction.platformOperators.findPlatformOperatorStatus(principal.userId) !== 'active') {
            return deny('not-operator');
        }

        if (
            command.requireRecentProof &&
            !isAuthenticationProofFreshAt(principal.authenticationEvidence.proof, nowSeconds * 1_000, {
                clockUncertaintyMs: this.clockUncertaintyMs,
                timestampPrecisionMs: principal.authenticationEvidence.timestampPrecisionMs,
            })
        ) {
            return deny('recent-proof-required');
        }

        return recordActivity() ? Object.freeze({ status: 'allowed' as const, principal }) : UNAUTHENTICATED;
    }

    private readNowSeconds(): ReturnType<ClockPort['now']> {
        const nowSeconds = this.clock.now();

        if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
            throw new RangeError('Authorization clock value is invalid.');
        }

        return nowSeconds;
    }
}

const UNAUTHENTICATED: AuthorizePlatformOperatorResult = Object.freeze({ status: 'unauthenticated' });

const deny = (reason: PlatformOperatorDenialReason): AuthorizePlatformOperatorResult =>
    Object.freeze({ status: 'denied', reason });
