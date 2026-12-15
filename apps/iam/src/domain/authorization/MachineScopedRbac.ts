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

import { permissionSelectorMatches } from './PermissionSelector';
import {
    evaluateScopedRolePermission,
    type ScopedRbacDecision,
    type ScopedRbacEvaluation,
} from './ScopedRbac';

/**
 * Applies the machine-token permission ceiling before current IAM RBAC.
 * The supplied permission IDs must be mapped from a signature-verified token
 * to exact approved catalog entries. This function does not parse or authenticate
 * tokens.
 */
export interface MachineScopedRbacEvaluation<
    TPrincipalId,
    TRoleId extends string,
    TPermissionId extends string
> extends ScopedRbacEvaluation<TPrincipalId, TRoleId, TPermissionId> {
    /** Exact permission IDs represented by the already-verified token scopes. */
    readonly tokenPermissionIds: readonly TPermissionId[];
}

export type MachineScopedRbacDecision =
    | ScopedRbacDecision
    | Readonly<{
          allowed: false;
          reason: 'token-scope-not-granted';
      }>;

/**
 * A token scope can only narrow an IAM decision. A matching scope is not a grant:
 * the current scoped-role evaluator must independently allow the same permission.
 */
export const evaluateMachineScopedPermission = <
    TPrincipalId,
    TRoleId extends string,
    TPermissionId extends string
>(input: MachineScopedRbacEvaluation<TPrincipalId, TRoleId, TPermissionId>): MachineScopedRbacDecision => {
    const tokenScopeMatches = input.tokenPermissionIds.some(tokenPermissionId =>
        permissionSelectorMatches(tokenPermissionId, input.permissionId)
    );

    if (!tokenScopeMatches) {
        return denyTokenScope();
    }

    return evaluateScopedRolePermission(input);
};

const denyTokenScope = (): MachineScopedRbacDecision =>
    Object.freeze({ allowed: false, reason: 'token-scope-not-granted' });
