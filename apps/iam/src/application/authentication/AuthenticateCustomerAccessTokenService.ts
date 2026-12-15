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

import type { ClockPort } from '../ports/ClockPort';
import type { CustomerAccessTokenClaims, CustomerAccessTokenVerifierPort } from '../ports/CustomerAccessTokenPort';
import type { CustomerSessionAuthenticationEvidence } from '../ports/SessionRepositoryPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';

export interface AuthenticateCustomerAccessTokenCommand {
    /** Bearer token from a trusted ingress boundary; never included in the result. */
    readonly accessToken: string;
}

export interface AuthenticatedCustomerPrincipal {
    readonly userId: string;
    readonly sessionId: CustomerAccessTokenClaims['sessionId'];
    readonly customerId: CustomerAccessTokenClaims['customerId'];
    readonly userSecurityEpoch: number;
    readonly accessTokenExpiresAtMs: number;
    readonly sessionVersion: number;
    readonly authenticationConnectionId: string | null;
    readonly authenticationEvidence: CustomerSessionAuthenticationEvidence;
}

export type AuthenticateCustomerAccessTokenResult =
    | Readonly<{ status: 'authenticated'; principal: AuthenticatedCustomerPrincipal }>
    | Readonly<{ status: 'unauthenticated' }>;

/**
 * Authenticates a customer token only when its signed claims still match a
 * current, active persisted session, User epoch, customer, and membership.
 * It does not record activity or authorize an action/resource; callers must
 * complete authorization before recording protected-call activity.
 */
export class AuthenticateCustomerAccessTokenService {
    constructor(
        private readonly accessTokens: CustomerAccessTokenVerifierPort,
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort
    ) {}

    async execute(command: AuthenticateCustomerAccessTokenCommand): Promise<AuthenticateCustomerAccessTokenResult> {
        if (typeof command.accessToken !== 'string' || command.accessToken.length === 0) {
            return UNAUTHENTICATED;
        }

        const verificationTimeSeconds = this.readNowSeconds();
        const claims = await this.accessTokens.verifyCustomerAccessToken(command.accessToken, verificationTimeSeconds);

        if (claims === undefined) {
            return UNAUTHENTICATED;
        }

        return this.unitOfWork.runInTransaction(transaction => {
            const nowSeconds = this.readNowSeconds();
            const nowMs = nowSeconds * 1_000;
            const accessTokenExpiresAtMs = claims.expiresAtSeconds * 1_000;

            if (
                claims.issuedAtSeconds > nowSeconds ||
                claims.notBeforeSeconds > nowSeconds ||
                claims.expiresAtSeconds <= nowSeconds ||
                !Number.isSafeInteger(nowMs) ||
                !Number.isSafeInteger(accessTokenExpiresAtMs)
            ) {
                return UNAUTHENTICATED;
            }

            const session = transaction.sessions.findCustomerSession(claims.sessionId);

            if (
                session === undefined ||
                session.sessionId !== claims.sessionId ||
                session.userId !== claims.userId ||
                session.customerId !== claims.customerId ||
                session.userSecurityEpoch !== claims.userSecurityEpoch ||
                session.revokedAtMs !== null ||
                session.createdAtMs > nowMs ||
                session.absoluteExpiresAtMs <= nowMs ||
                session.idleExpiresAtMs <= nowMs ||
                session.idleTimeoutMs < 1 ||
                session.authenticationEvidence === null
            ) {
                return UNAUTHENTICATED;
            }

            const userStatus = transaction.identities.findUserStatus(session.userId);
            const currentSecurityEpoch = transaction.identities.findUserSecurityEpoch(session.userId);
            const customer = transaction.memberships.findCustomerMembership(session.userId, claims.customerId);
            const customerStatus = transaction.memberships.findCustomerStatus(claims.customerId);
            const sessionTokenDeadlineMs = Math.min(session.idleExpiresAtMs, session.absoluteExpiresAtMs);

            if (
                userStatus !== 'active' ||
                currentSecurityEpoch !== claims.userSecurityEpoch ||
                !Number.isSafeInteger(currentSecurityEpoch) ||
                customer?.status !== 'active' ||
                customerStatus !== 'active' ||
                !Number.isSafeInteger(sessionTokenDeadlineMs) ||
                accessTokenExpiresAtMs > sessionTokenDeadlineMs
            ) {
                return UNAUTHENTICATED;
            }

            return Object.freeze({
                status: 'authenticated' as const,
                principal: Object.freeze({
                    userId: session.userId,
                    sessionId: claims.sessionId,
                    customerId: claims.customerId,
                    userSecurityEpoch: claims.userSecurityEpoch,
                    accessTokenExpiresAtMs,
                    sessionVersion: session.version,
                    authenticationConnectionId: session.authenticationConnectionId,
                    authenticationEvidence: session.authenticationEvidence,
                }),
            });
        });
    }

    private readNowSeconds() {
        const nowSeconds = this.clock.now();

        if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
            throw new RangeError('Customer access-token clock value is invalid.');
        }

        return nowSeconds;
    }
}

const UNAUTHENTICATED: AuthenticateCustomerAccessTokenResult = Object.freeze({ status: 'unauthenticated' });
