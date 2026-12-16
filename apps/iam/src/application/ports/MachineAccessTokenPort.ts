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

import { z } from 'zod';
import {
    MachineClientBindingIdSchema,
    ServicePrincipalIdSchema,
} from '../../domain/identifiers';
import { UnixTimestampSecondsSchema, type UnixTimestampSeconds } from '../../domain/durations';
import { UuidV7Schema } from '../../types/UuidV7';

export const MACHINE_ACCESS_TOKEN_LIFETIME_SECONDS = 300;
export const MACHINE_ACCESS_TOKEN_CLOCK_TOLERANCE_SECONDS = 30;

/** Claims belonging to the IAM-owned machine access-token profile. */
export const MachineAccessTokenClaimsSchema = z
    .strictObject({
        servicePrincipalId: ServicePrincipalIdSchema,
        /** IAM binding identifier used for selective retirement; never a provider client identifier. */
        bindingId: MachineClientBindingIdSchema,
        resource: z.string(),
        permissionIds: z.array(z.string()).readonly(),
        tokenId: UuidV7Schema,
        issuedAtSeconds: UnixTimestampSecondsSchema,
        notBeforeSeconds: UnixTimestampSecondsSchema,
        expiresAtSeconds: UnixTimestampSecondsSchema,
    })
    .readonly();

export type MachineAccessTokenClaims = z.infer<typeof MachineAccessTokenClaimsSchema>;

/** Signs IAM-owned machine access tokens; the upstream provider token is never passed here. */
export type MachineAccessTokenSignerPort = {
    issueMachineAccessToken(claims: MachineAccessTokenClaims): Promise<string>;
};

/** Verifies only against trusted local IAM keys and a resource derived from authenticated BC identity. */
export type MachineAccessTokenVerifierPort = {
    verifyMachineAccessToken(
        token: string,
        expectedResource: string,
        nowSeconds: UnixTimestampSeconds
    ): Promise<MachineAccessTokenClaims | undefined>;
};

/** Atomic runtime capabilities backed by one trusted IAM issuer/keyring snapshot. */
export type MachineAccessTokenRuntimePort = MachineAccessTokenSignerPort & MachineAccessTokenVerifierPort & {
    readonly hasMachineSigner: boolean;
    readonly hasMachineVerifier: boolean;
};
