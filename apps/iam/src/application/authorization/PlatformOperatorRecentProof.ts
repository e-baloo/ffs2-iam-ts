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

import { AuthenticationProofV1Schema, isAuthenticationProofFreshAt } from '../authentication/AuthenticationProof';
import type { AuthenticatedCustomerPrincipal } from '../authentication/AuthenticateCustomerAccessTokenService';
import type { IamTransactionPort } from '../ports/IamTransactionPort';
import { CustomerIdSchema } from '../../domain/identifiers';
import { UuidV7Schema } from '../../types/UuidV7';

/**
 * Re-reads an IAM-authenticated principal supplied by the caller; it never trusts request-supplied identity fields
 * beyond their shape, and every security decision below is re-derived from current transaction state.
 */
export const readAuthenticatedPrincipal = (value: unknown): AuthenticatedCustomerPrincipal | undefined => {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
        return undefined;
    }

    const principal = value as Record<string, unknown>;
    const userId = principal.userId;
    const sessionId = UuidV7Schema.safeParse(principal.sessionId);
    const customerId = CustomerIdSchema.safeParse(principal.customerId);
    const authenticationConnectionId = principal.authenticationConnectionId;
    const authenticationEvidence = principal.authenticationEvidence;

    if (
        typeof userId !== 'string' ||
        userId.length === 0 ||
        !sessionId.success ||
        !customerId.success ||
        !Number.isSafeInteger(principal.userSecurityEpoch) ||
        (principal.userSecurityEpoch as number) < 0 ||
        !Number.isSafeInteger(principal.accessTokenExpiresAtMs) ||
        (principal.accessTokenExpiresAtMs as number) < 1 ||
        !Number.isSafeInteger(principal.sessionVersion) ||
        (principal.sessionVersion as number) < 0 ||
        !(
            authenticationConnectionId === null ||
            (typeof authenticationConnectionId === 'string' &&
                authenticationConnectionId.length > 0 &&
                authenticationConnectionId.length <= 128)
        ) ||
        authenticationEvidence === null ||
        typeof authenticationEvidence !== 'object' ||
        Array.isArray(authenticationEvidence)
    ) {
        return undefined;
    }

    const evidence = authenticationEvidence as Record<string, unknown>;
    const proof = AuthenticationProofV1Schema.safeParse(evidence.proof);

    if (!proof.success || !Number.isSafeInteger(evidence.timestampPrecisionMs) || (evidence.timestampPrecisionMs as number) < 1) {
        return undefined;
    }

    return Object.freeze({
        userId,
        sessionId: sessionId.data,
        customerId: customerId.data,
        userSecurityEpoch: principal.userSecurityEpoch as number,
        accessTokenExpiresAtMs: principal.accessTokenExpiresAtMs as number,
        sessionVersion: principal.sessionVersion as number,
        authenticationConnectionId,
        authenticationEvidence: Object.freeze({
            proof: Object.freeze(proof.data),
            timestampPrecisionMs: evidence.timestampPrecisionMs as number,
        }),
    });
};

export const readCurrentOperatorSessionEvidence = (
    transaction: IamTransactionPort,
    principal: AuthenticatedCustomerPrincipal,
    nowMs: number
): AuthenticatedCustomerPrincipal['authenticationEvidence'] | undefined => {
    const session = transaction.sessions.findCustomerSession(principal.sessionId);

    if (
        session === undefined ||
        session.sessionId !== principal.sessionId ||
        session.userId !== principal.userId ||
        session.customerId !== principal.customerId ||
        session.version !== principal.sessionVersion ||
        session.userSecurityEpoch !== principal.userSecurityEpoch ||
        session.revokedAtMs !== null ||
        session.createdAtMs > nowMs ||
        session.lastActivityAtMs > nowMs ||
        session.idleTimeoutMs < 1 ||
        session.idleExpiresAtMs <= nowMs ||
        session.absoluteExpiresAtMs <= nowMs ||
        principal.accessTokenExpiresAtMs <= nowMs ||
        principal.accessTokenExpiresAtMs > Math.min(session.idleExpiresAtMs, session.absoluteExpiresAtMs) ||
        principal.authenticationConnectionId !== session.authenticationConnectionId ||
        transaction.identities.findUserStatus(principal.userId) !== 'active' ||
        transaction.identities.findUserSecurityEpoch(principal.userId) !== principal.userSecurityEpoch ||
        transaction.memberships.findCustomerMembership(principal.userId, principal.customerId)?.status !== 'active' ||
        transaction.memberships.findCustomerStatus(principal.customerId) !== 'active' ||
        session.authenticationEvidence === null ||
        !sameAuthenticationEvidence(session.authenticationEvidence, principal.authenticationEvidence)
    ) {
        return undefined;
    }

    return session.authenticationEvidence;
};

const sameAuthenticationEvidence = (
    left: AuthenticatedCustomerPrincipal['authenticationEvidence'],
    right: AuthenticatedCustomerPrincipal['authenticationEvidence']
): boolean =>
    left.timestampPrecisionMs === right.timestampPrecisionMs &&
    left.proof.version === right.proof.version &&
    left.proof.method === right.proof.method &&
    left.proof.uv === right.proof.uv &&
    left.proof.authenticated_at_ms === right.proof.authenticated_at_ms;

/**
 * True only for an active platform operator whose current, unrevoked session carries verified
 * phishing-resistant proof that is still strictly fresh at `nowMs` (sensitive permission-configuration effect).
 */
export const hasActiveOperatorWithFreshProof = (
    transaction: IamTransactionPort,
    principal: AuthenticatedCustomerPrincipal,
    nowMs: number,
    clockUncertaintyMs: number
): boolean => {
    if (transaction.platformOperators.findPlatformOperatorStatus(principal.userId) !== 'active') {
        return false;
    }

    const evidence = readCurrentOperatorSessionEvidence(transaction, principal, nowMs);

    return (
        evidence !== undefined &&
        isAuthenticationProofFreshAt(evidence.proof, nowMs, {
            clockUncertaintyMs,
            timestampPrecisionMs: evidence.timestampPrecisionMs,
        })
    );
};
