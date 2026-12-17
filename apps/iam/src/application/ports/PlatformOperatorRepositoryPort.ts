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

export type PlatformOperatorBindingStatus = 'active' | 'revoked';

export type PlatformOperatorBootstrapCompletion = {
    readonly completedAtMs: number;
    readonly initialOperatorUserId: string;
};

export type InitialPlatformOperatorBootstrapOutcome =
    | { readonly status: 'created' }
    | { readonly status: 'bootstrap-already-completed' }
    | { readonly status: 'assignment-already-exists' }
    | { readonly status: 'operator-not-found' };

/** One operator binding with its User's status; never the external identity (issuer/subject). */
export type PlatformOperatorSummary = Readonly<{
    userId: string;
    bindingStatus: PlatformOperatorBindingStatus;
    userStatus: 'active' | 'suspended' | 'deleted';
    createdAtMs: number;
    revokedAtMs?: number;
}>;

export type PlatformOperatorListQuery = Readonly<{ offset: number; limit: number }>;

export type PlatformOperatorBindingGrantOutcome = 'created' | 'reactivated' | 'unchanged';
export type PlatformOperatorBindingRevocationOutcome = 'revoked' | 'unchanged' | 'not-found';

/** Local bootstrap state and operator binding, transaction-scoped with identity and audit. */
export type PlatformOperatorRepositoryPort = {
    findBootstrapCompletion(): PlatformOperatorBootstrapCompletion | undefined;
    findPlatformOperatorStatus(userId: string): PlatformOperatorBindingStatus | undefined;
    /** Every binding, active and revoked, oldest first, with the total counted in the same transaction. */
    listPlatformOperators(
        query: PlatformOperatorListQuery
    ): Readonly<{ items: readonly PlatformOperatorSummary[]; totalItems: number }>;
    /**
     * Operators other than `excludingUserId` who are usable: an active binding of an active User. Used by the
     * last-operator rule, which must run in the same transaction as the change it guards.
     */
    countActivePlatformOperators(query: Readonly<{ excludingUserId: string }>): number;
    /**
     * Makes the User's binding active: a first grant inserts the row, a revoked row is reactivated (its
     * `created_at_ms` is kept and `revoked_at_ms` cleared), an already active one is `unchanged`. The caller has
     * already checked that the User exists and is active, in this same transaction.
     */
    grantPlatformOperatorBinding(userId: string, grantedAtMs: number): PlatformOperatorBindingGrantOutcome;
    /** Revokes an active binding; a revoked one is `unchanged` and a User that never had one is `not-found`. */
    revokePlatformOperatorBinding(userId: string, revokedAtMs: number): PlatformOperatorBindingRevocationOutcome;
    createInitialPlatformOperatorBinding(
        userId: string,
        createdAtMs: number
    ): InitialPlatformOperatorBootstrapOutcome;
};
