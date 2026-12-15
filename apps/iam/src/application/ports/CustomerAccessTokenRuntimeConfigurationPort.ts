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

/** Trusted internal control for atomically replacing the active token keys. */
export interface CustomerAccessTokenRuntimeConfigurationPort {
    reload(): void;
}

/** Shared atomic signer/verifier instance used only by internal DI composition. */
export interface CustomerAccessTokenRuntimePort {
    readonly hasSigner: boolean;
    readonly hasVerifier: boolean;
}
