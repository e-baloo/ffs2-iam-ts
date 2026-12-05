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

export interface CustomerSessionCreation {
    readonly sessionId: string;
    readonly userId: string;
    readonly customerId: string;
    readonly createdAtMs: number;
    readonly idleTimeoutMs: number;
    readonly absoluteExpiresAtMs: number;
}

export interface CustomerSessionRecord extends CustomerSessionCreation {
    readonly userSecurityEpoch: number;
    readonly lastActivityAtMs: number;
    readonly idleExpiresAtMs: number;
    readonly revokedAtMs: number | null;
    readonly version: number;
}

export type SessionActivityOutcome =
    | { readonly status: 'recorded'; readonly session: CustomerSessionRecord }
    | {
          readonly status:
              | 'not-found'
              | 'revoked'
              | 'user-unavailable'
              | 'security-epoch-changed'
              | 'absolute-expired'
              | 'idle-expired'
              | 'changed-concurrently';
      };

export type SessionRevocationOutcome =
    | { readonly status: 'revoked' }
    | { readonly status: 'already-revoked' }
    | { readonly status: 'not-found' };

/**
 * Session persistence operations available only inside a local IAM transaction.
 * Callers must append required creation/revocation audit and outbox evidence in
 * the same transaction. Activity updates are not separate audit events.
 */
export interface SessionRepositoryPort {
    /** Creates only for an active User, active customer and active customer membership. */
    createCustomerSession(session: CustomerSessionCreation): boolean;
    findCustomerSession(sessionId: string): CustomerSessionRecord | undefined;
    /**
     * Revalidates current User/session state and commits one uncoalesced
     * activity update. `nowMs` must be sampled after acquiring the transaction.
     * This is not a full access decision: callers must also check current
     * membership, projections, RBAC, proof and resource scope.
     */
    recordAuthorizedActivity(sessionId: string, nowMs: number): SessionActivityOutcome;
    /**
     * Revokes an existing active session once. Repeating the operation is an
     * idempotent no-op; an absent session remains distinguishable. Callers
     * append success audit only for the `revoked` transition.
     */
    revokeCustomerSession(sessionId: string, revokedAtMs: number): SessionRevocationOutcome;
}
