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

export interface PlatformOperatorBootstrapCompletion {
    readonly completedAtMs: number;
    readonly initialOperatorUserId: string;
}

export type InitialPlatformOperatorBootstrapOutcome =
    | { readonly status: 'created' }
    | { readonly status: 'bootstrap-already-completed' }
    | { readonly status: 'assignment-already-exists' }
    | { readonly status: 'operator-not-found' };

/** Local bootstrap state and operator binding, transaction-scoped with identity and audit. */
export interface PlatformOperatorRepositoryPort {
    findBootstrapCompletion(): PlatformOperatorBootstrapCompletion | undefined;
    findPlatformOperatorStatus(userId: string): PlatformOperatorBindingStatus | undefined;
    createInitialPlatformOperatorBinding(
        userId: string,
        createdAtMs: number
    ): InitialPlatformOperatorBootstrapOutcome;
}
