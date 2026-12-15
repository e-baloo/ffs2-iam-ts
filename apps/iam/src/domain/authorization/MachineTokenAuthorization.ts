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

import {
    evaluateMachineScopedPermission,
    type MachineScopedRbacDecision,
    type MachineScopedRbacEvaluation,
} from './MachineScopedRbac';
import { validateExactMachineAudience } from './MachineTokenAudience';

/** Values must come from a signature-verified IAM token and trusted BC identity/resource mapping. */
export interface MachineTokenAuthorizationEvaluation<
    TPrincipalId,
    TRoleId extends string,
    TPermissionId extends string
> extends MachineScopedRbacEvaluation<TPrincipalId, TRoleId, TPermissionId> {
    readonly tokenAudienceValues: readonly string[];
    readonly expectedAudience: string;
}

export type MachineTokenAuthorizationDecision =
    | MachineScopedRbacDecision
    | Readonly<{ allowed: false; reason: 'invalid-expected-audience' | 'audience-not-exact' }>;

/**
 * Requires exact resource audience, token PermissionId ceiling, and current IAM RBAC.
 * It assumes cryptographic token verification and trusted BC/resource resolution already happened.
 */
export const evaluateMachineTokenAuthorization = <
    TPrincipalId,
    TRoleId extends string,
    TPermissionId extends string
>(input: MachineTokenAuthorizationEvaluation<TPrincipalId, TRoleId, TPermissionId>): MachineTokenAuthorizationDecision => {
    const audience = validateExactMachineAudience(input);

    if (audience.status === 'rejected') {
        return Object.freeze({ allowed: false, reason: audience.reason });
    }

    return evaluateMachineScopedPermission(input);
};
