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
import type { CustomerSessionAuthenticationEvidence } from './SessionRepositoryPort';

export type OperatorSessionCreation = {
    readonly sessionId: string;
    readonly userId: string;
    readonly createdAtMs: number;
    readonly idleTimeoutMs: number;
    readonly absoluteExpiresAtMs: number;
    /** Trusted server-side OIDC connection that authenticated this operator. */
    readonly authenticationConnectionId: string;
    /** Always present: an operator session without verified phishing-resistant proof cannot exist. */
    readonly authenticationEvidence: CustomerSessionAuthenticationEvidence;
};

export type OperatorSessionRecord = OperatorSessionCreation & {
    readonly userSecurityEpoch: number;
    readonly lastActivityAtMs: number;
    readonly idleExpiresAtMs: number;
    readonly revokedAtMs: number | null;
    readonly version: number;
};

export type OperatorSessionActivityOutcome =
    | { readonly status: 'recorded'; readonly session: OperatorSessionRecord }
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

export type OperatorSessionRevocationOutcome =
    | { readonly status: 'revoked' }
    | { readonly status: 'already-revoked' }
    | { readonly status: 'not-found' };

export type OperatorRefreshFamilyCreation = {
    readonly familyId: string;
    readonly sessionId: string;
    readonly initialCredentialDigest: RefreshCredentialDigest;
    readonly nowMs: number;
    readonly credentialLifetimeMs: number;
};

export type OperatorRefreshFamilyCreationOutcome =
    | { readonly status: 'created'; readonly credentialExpiresAtMs: number }
    | { readonly status: 'session-unavailable' };

export type OperatorRefreshCredentialRotation = {
    readonly currentCredentialDigest: RefreshCredentialDigest;
    readonly nextCredentialDigest: RefreshCredentialDigest;
    readonly nowMs: number;
    readonly credentialLifetimeMs: number;
    /** Signed access-token issue time, rechecked after acquiring the write transaction. */
    readonly accessTokenIssuedAtMs: number;
    /** Signed access-token deadline; rotation must reject stale or overlong tokens. */
    readonly accessTokenExpiresAtMs: number;
};

export type OperatorRefreshCredentialRotationOutcome =
    | { readonly status: 'rotated'; readonly session: OperatorSessionRecord; readonly credentialExpiresAtMs: number }
    | { readonly status: 'replay-detected'; readonly userId: string }
    | { readonly status: 'credential-unavailable' };

/**
 * Global platform-operator session persistence, available only inside a local IAM transaction. It mirrors the
 * customer session repository but has no customer, membership or customer-selection dependency: an operator
 * session is a separate aggregate, never a customer-less customer session. Creation and refresh require an
 * active User and an active platform-operator binding; callers append the matching audit evidence in the same
 * transaction.
 */
export type OperatorSessionRepositoryPort = {
    /** Creates only for an active User with an active platform-operator binding; returns whether a row was written. */
    createOperatorSession(session: OperatorSessionCreation): boolean;
    findOperatorSession(sessionId: string): OperatorSessionRecord | undefined;
    /** Revalidates current User/session state and commits one uncoalesced activity update; not a full access decision. */
    recordAuthorizedActivity(sessionId: string, nowMs: number): OperatorSessionActivityOutcome;
    /** Revokes one session and its refresh family once; repeating is an idempotent no-op. */
    revokeOperatorSession(sessionId: string, revokedAtMs: number): OperatorSessionRevocationOutcome;
    /** Revokes every not-yet-revoked operator session of one User and returns how many changed. */
    revokeActiveOperatorSessionsForUser(query: Readonly<{ userId: string; revokedAtMs: number }>): number;
    createOperatorRefreshFamily(input: OperatorRefreshFamilyCreation): OperatorRefreshFamilyCreationOutcome;
    /** Read-only preflight for signing a replacement access token before consuming refresh. */
    findOperatorRefreshCredentialSession(input: {
        readonly credentialDigest: RefreshCredentialDigest;
        readonly nowMs: number;
    }): OperatorSessionRecord | undefined;
    /** Single-use rotation; replay atomically revokes only its family and session. */
    rotateOperatorRefreshCredential(input: OperatorRefreshCredentialRotation): OperatorRefreshCredentialRotationOutcome;
};
