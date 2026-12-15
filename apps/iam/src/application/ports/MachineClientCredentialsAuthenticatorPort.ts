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

export interface MachineClientCredentials {
    readonly clientIdentifier: string;
    /** Ephemeral secret supplied by the machine client; never persist or log it. */
    readonly clientSecret: string;
}

/** Exact provider identity established only after successful upstream authentication. */
export interface VerifiedMachineClientIdentity {
    readonly issuer: string;
    readonly clientIdentifier: string;
}

/** Authenticates machine credentials with the configured upstream identity provider. */
export interface MachineClientCredentialsAuthenticatorPort {
    authenticate(credentials: MachineClientCredentials): Promise<VerifiedMachineClientIdentity>;
}
