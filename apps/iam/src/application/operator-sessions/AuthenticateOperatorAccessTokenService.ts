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
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { OperatorAccessTokenClaims, OperatorAccessTokenVerifierPort } from '../ports/OperatorAccessTokenPort';
import type { CustomerSessionAuthenticationEvidence } from '../ports/SessionRepositoryPort';

/**
 * The IAM-authenticated global platform operator. It deliberately has no customer, and the `kind` discriminant
 * keeps it distinguishable from a customer principal. Authentication proves a live session of an active User at
 * the current epoch; it does not prove operator authority, which callers re-derive from the operator binding.
 */
export type AuthenticatedOperatorSessionPrincipal = {
    readonly kind: 'operator-session';
    readonly userId: string;
    readonly sessionId: OperatorAccessTokenClaims['sessionId'];
    readonly userSecurityEpoch: number;
    readonly accessTokenExpiresAtMs: number;
    readonly sessionVersion: number;
    readonly authenticationConnectionId: string;
    readonly authenticationEvidence: CustomerSessionAuthenticationEvidence;
};

export type AuthenticateOperatorAccessTokenResult =
    | Readonly<{ status: 'authenticated'; principal: AuthenticatedOperatorSessionPrincipal }>
    | Readonly<{ status: 'unauthenticated' }>;

/**
 * Authenticates an operator token only when its signed claims still match a current, unrevoked, unexpired
 * operator session and an active User at the same security epoch. It does not record activity, and it does not
 * check the operator binding: a demoted operator still holds an authenticated session (and can log out), while
 * every operator effect separately requires an active binding.
 */
export class AuthenticateOperatorAccessTokenService {
    constructor(
        private readonly accessTokens: OperatorAccessTokenVerifierPort,
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort
    ) {}

    async execute(command: { readonly accessToken: string }): Promise<AuthenticateOperatorAccessTokenResult> {
        if (typeof command?.accessToken !== 'string' || command.accessToken.length === 0) {
            return UNAUTHENTICATED;
        }

        const claims = await this.accessTokens.verifyOperatorAccessToken(command.accessToken, this.readNowSeconds());

        if (claims === undefined) {
            return UNAUTHENTICATED;
        }

        return this.unitOfWork.runInTransaction(transaction => {
            const principal = resolveAuthenticatedOperatorPrincipal(transaction, claims, this.readNowSeconds());

            return principal === undefined ? UNAUTHENTICATED : Object.freeze({ status: 'authenticated' as const, principal });
        });
    }

    private readNowSeconds() {
        const nowSeconds = this.clock.now();

        if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
            throw new RangeError('Operator access-token clock value is invalid.');
        }

        return nowSeconds;
    }
}

/**
 * Re-derives the authenticated operator principal from verified token claims and current transaction state, so
 * authentication and the authorization decision observe one transaction. Fails closed without saying which check failed.
 */
export const resolveAuthenticatedOperatorPrincipal = (
    transaction: IamTransactionPort,
    claims: OperatorAccessTokenClaims,
    nowSeconds: number
): AuthenticatedOperatorSessionPrincipal | undefined => {
    const nowMs = nowSeconds * 1_000;
    const accessTokenExpiresAtMs = claims.expiresAtSeconds * 1_000;

    if (
        claims.issuedAtSeconds > nowSeconds ||
        claims.notBeforeSeconds > nowSeconds ||
        claims.expiresAtSeconds <= nowSeconds ||
        !Number.isSafeInteger(nowMs) ||
        !Number.isSafeInteger(accessTokenExpiresAtMs)
    ) {
        return undefined;
    }

    const session = transaction.operatorSessions.findOperatorSession(claims.sessionId);

    if (
        session === undefined ||
        session.sessionId !== claims.sessionId ||
        session.userId !== claims.userId ||
        session.userSecurityEpoch !== claims.userSecurityEpoch ||
        session.revokedAtMs !== null ||
        session.createdAtMs > nowMs ||
        session.absoluteExpiresAtMs <= nowMs ||
        session.idleExpiresAtMs <= nowMs ||
        session.idleTimeoutMs < 1 ||
        accessTokenExpiresAtMs > Math.min(session.idleExpiresAtMs, session.absoluteExpiresAtMs) ||
        transaction.identities.findUserStatus(session.userId) !== 'active' ||
        transaction.identities.findUserSecurityEpoch(session.userId) !== claims.userSecurityEpoch
    ) {
        return undefined;
    }

    return Object.freeze({
        kind: 'operator-session' as const,
        userId: session.userId,
        sessionId: claims.sessionId,
        userSecurityEpoch: claims.userSecurityEpoch,
        accessTokenExpiresAtMs,
        sessionVersion: session.version,
        authenticationConnectionId: session.authenticationConnectionId,
        authenticationEvidence: session.authenticationEvidence,
    });
};

const UNAUTHENTICATED: AuthenticateOperatorAccessTokenResult = Object.freeze({ status: 'unauthenticated' });
