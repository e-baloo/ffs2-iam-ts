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

/** Local bootstrap state and operator binding, transaction-scoped with identity and audit. */
export type PlatformOperatorRepositoryPort = {
    findBootstrapCompletion(): PlatformOperatorBootstrapCompletion | undefined;
    findPlatformOperatorStatus(userId: string): PlatformOperatorBindingStatus | undefined;
    /**
     * Operators other than `excludingUserId` who are usable: an active binding of an active User. Used by the
     * last-operator rule, which must run in the same transaction as the change it guards.
     */
    countActivePlatformOperators(query: Readonly<{ excludingUserId: string }>): number;
    createInitialPlatformOperatorBinding(
        userId: string,
        createdAtMs: number
    ): InitialPlatformOperatorBootstrapOutcome;
};
