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
import type { AuthenticatedOperatorSessionPrincipal } from '../operator-sessions/AuthenticateOperatorAccessTokenService';
import type { IamTransactionPort } from '../ports/IamTransactionPort';
import { CustomerIdSchema } from '../../domain/identifiers';
import { UuidV7Schema } from '../../types/UuidV7';

/**
 * An IAM-authenticated caller of a platform-operator use case: either the global operator session (`kind:
 * 'operator-session'`, no customer) or, until the operator login exists, a customer session of a customer where the
 * operator is an active member (ADR-064).
 */
export type AuthenticatedPlatformOperatorPrincipal = AuthenticatedCustomerPrincipal | AuthenticatedOperatorSessionPrincipal;

/**
 * Re-reads an IAM-authenticated principal supplied by the caller; it never trusts request-supplied identity fields
 * beyond their shape, and every security decision below is re-derived from current transaction state.
 */
export const readAuthenticatedPrincipal = (value: unknown): AuthenticatedPlatformOperatorPrincipal | undefined => {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
        return undefined;
    }

    const principal = value as Record<string, unknown>;
    const kind = principal.kind;
    const userId = principal.userId;
    const sessionId = UuidV7Schema.safeParse(principal.sessionId);
    const authenticationConnectionId = principal.authenticationConnectionId;
    const authenticationEvidence = principal.authenticationEvidence;

    if (
        (kind !== undefined && kind !== 'operator-session') ||
        typeof userId !== 'string' ||
        userId.length === 0 ||
        !sessionId.success ||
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

    const common = {
        userId,
        sessionId: sessionId.data,
        userSecurityEpoch: principal.userSecurityEpoch as number,
        accessTokenExpiresAtMs: principal.accessTokenExpiresAtMs as number,
        sessionVersion: principal.sessionVersion as number,
        authenticationEvidence: Object.freeze({
            proof: Object.freeze(proof.data),
            timestampPrecisionMs: evidence.timestampPrecisionMs as number,
        }),
    };

    if (kind === 'operator-session') {
        // A global operator session has no customer, and always names its trusted connection.
        if (principal.customerId !== undefined || typeof authenticationConnectionId !== 'string') {
            return undefined;
        }

        return Object.freeze({ kind: 'operator-session' as const, ...common, authenticationConnectionId });
    }

    const customerId = CustomerIdSchema.safeParse(principal.customerId);

    return customerId.success
        ? Object.freeze({ ...common, customerId: customerId.data, authenticationConnectionId })
        : undefined;
};

export const readCurrentOperatorSessionEvidence = (
    transaction: IamTransactionPort,
    principal: AuthenticatedPlatformOperatorPrincipal,
    nowMs: number
): AuthenticatedCustomerPrincipal['authenticationEvidence'] | undefined => {
    if ('kind' in principal) {
        return readCurrentGlobalOperatorSessionEvidence(transaction, principal, nowMs);
    }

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

const readCurrentGlobalOperatorSessionEvidence = (
    transaction: IamTransactionPort,
    principal: AuthenticatedOperatorSessionPrincipal,
    nowMs: number
): AuthenticatedCustomerPrincipal['authenticationEvidence'] | undefined => {
    const session = transaction.operatorSessions.findOperatorSession(principal.sessionId);

    if (
        session === undefined ||
        session.sessionId !== principal.sessionId ||
        session.userId !== principal.userId ||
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
    principal: AuthenticatedPlatformOperatorPrincipal,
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
