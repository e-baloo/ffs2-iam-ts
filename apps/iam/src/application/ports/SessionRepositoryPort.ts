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

import type { RefreshCredentialDigest } from '../../types/RefreshCredentialDigest';
import type { AuthenticationProofV1 } from '../authentication/AuthenticationProof';

export type CustomerSessionAuthenticationEvidence = {
    readonly proof: AuthenticationProofV1;
    /** Provider timestamp source resolution; Keycloak `auth_time` is one second. */
    readonly timestampPrecisionMs: number;
};

export type CustomerSessionCreation = {
    readonly sessionId: string;
    readonly userId: string;
    readonly customerId: string;
    readonly createdAtMs: number;
    readonly idleTimeoutMs: number;
    readonly absoluteExpiresAtMs: number;
    /** Trusted server-side OIDC connection used to authenticate this session; null disables customer switching. */
    readonly authenticationConnectionId: string | null;
    /** Null means no verified provider evidence is available; protected effects must fail closed. */
    readonly authenticationEvidence: CustomerSessionAuthenticationEvidence | null;
};

export type CustomerSessionRecord = CustomerSessionCreation & {
    readonly userSecurityEpoch: number;
    readonly lastActivityAtMs: number;
    readonly idleExpiresAtMs: number;
    readonly revokedAtMs: number | null;
    readonly version: number;
};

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

export type CustomerRefreshFamilyCreation = {
    readonly familyId: string;
    readonly sessionId: string;
    readonly initialCredentialDigest: RefreshCredentialDigest;
    readonly nowMs: number;
    readonly credentialLifetimeMs: number;
};

export type CustomerRefreshFamilyCreationOutcome =
    | { readonly status: 'created'; readonly credentialExpiresAtMs: number }
    | { readonly status: 'session-unavailable' };

export type CustomerRefreshCredentialRotation = {
    readonly currentCredentialDigest: RefreshCredentialDigest;
    readonly nextCredentialDigest: RefreshCredentialDigest;
    readonly nowMs: number;
    readonly credentialLifetimeMs: number;
    /** Signed access-token issue time, rechecked after acquiring the write transaction. */
    readonly accessTokenIssuedAtMs: number;
    /** Signed access-token deadline; rotation must reject stale or overlong tokens. */
    readonly accessTokenExpiresAtMs: number;
};

export type CustomerRefreshCredentialRotationOutcome =
    | { readonly status: 'rotated'; readonly session: CustomerSessionRecord; readonly credentialExpiresAtMs: number }
    | { readonly status: 'replay-detected'; readonly userId: string; readonly customerId: string }
    | { readonly status: 'credential-unavailable' };

/**
 * Session persistence operations available only inside a local IAM transaction.
 * Callers must append required creation/revocation audit and outbox evidence in
 * the same transaction. Activity updates are not separate audit events.
 */
export type SessionRepositoryPort = {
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
     * append success audit only for the `revoked` transition. The first
     * revocation also closes the session's active refresh family atomically.
     */
    revokeCustomerSession(sessionId: string, revokedAtMs: number): SessionRevocationOutcome;
    /**
     * Revokes every not-yet-revoked session of one User in exactly one customer, with its refresh families, and
     * returns how many sessions changed (the caller appends one revocation event per session). Sessions of the
     * User in other customers and the User's security epoch are untouched.
     */
    revokeActiveCustomerSessionsForUserInCustomer(
        query: Readonly<{ userId: string; customerId: string; revokedAtMs: number }>
    ): number;
    /**
     * Revokes every not-yet-revoked session of one User in every customer, with its refresh families, and returns
     * the customer of each session that changed (the caller appends one revocation event per entry). The User's
     * security epoch is the caller's business.
     */
    revokeActiveSessionsForUser(query: Readonly<{ userId: string; revokedAtMs: number }>): readonly string[];
    /** Revokes all sessions and refresh families at or before a User epoch in the caller's transaction. */
    revokePriorCustomerSessionsForUser(userId: string, throughSecurityEpoch: number, revokedAtMs: number): void;
    /** Creates the first digest-only refresh family for a newly-created session. */
    createCustomerRefreshFamily(input: CustomerRefreshFamilyCreation): CustomerRefreshFamilyCreationOutcome;
    /** Read-only preflight for signing a replacement access token before consuming refresh. */
    findCustomerRefreshCredentialSession(input: {
        readonly credentialDigest: RefreshCredentialDigest;
        readonly nowMs: number;
    }): CustomerSessionRecord | undefined;
    /** Single-use rotation; replay atomically revokes only its family and session. */
    rotateCustomerRefreshCredential(
        input: CustomerRefreshCredentialRotation
    ): CustomerRefreshCredentialRotationOutcome;
};
