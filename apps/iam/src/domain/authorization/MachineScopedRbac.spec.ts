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

import { describe, expect, it } from 'vitest';
import { parseCustomerId } from '../identifiers';
import { evaluateMachineScopedPermission, type MachineScopedRbacEvaluation } from './MachineScopedRbac';

const customerScope = { kind: 'customer', customerId: parseCustomerId('1000000001') } as const;
const permissionId = 'orders:order.read';
const roleId = 'orders-reader';

const baseEvaluation: MachineScopedRbacEvaluation<string, string, string> = {
    principalId: 'service-principal-1',
    permissionId,
    scope: customerScope,
    tokenPermissionIds: [permissionId],
    permissions: [{ id: permissionId, allowedScopes: ['customer'] }],
    roles: [{ id: roleId, scope: customerScope, permissionIds: [permissionId] }],
    assignments: [{ principalId: 'service-principal-1', roleId, scope: customerScope }],
};

const evaluate = (overrides: Partial<typeof baseEvaluation> = {}) =>
    evaluateMachineScopedPermission({ ...baseEvaluation, ...overrides });

describe('machine token scope ceiling over scoped RBAC', () => {
    it('allows only when the token scope and current IAM role both cover the exact permission', () => {
        expect(evaluate()).toEqual({ allowed: true });
    });

    it('denies a permission outside token scopes even when an IAM role grants it', () => {
        expect(evaluate({ tokenPermissionIds: ['orders:order.write'] })).toEqual({
            allowed: false,
            reason: 'token-scope-not-granted',
        });
    });

    it('does not let a token scope replace a current IAM role assignment', () => {
        expect(evaluate({ assignments: [] })).toEqual({
            allowed: false,
            reason: 'no-role-assignment',
        });
    });

    it('does not let a token scope override an explicit IAM Deny', () => {
        expect(
            evaluate({
                roles: [
                    { id: 'reader', scope: customerScope, permissionIds: [permissionId] },
                    { id: 'restricted', scope: customerScope, permissionIds: [], deniedPermissionIds: [permissionId] },
                ],
                assignments: [
                    { principalId: 'service-principal-1', roleId: 'reader', scope: customerScope },
                    { principalId: 'service-principal-1', roleId: 'restricted', scope: customerScope },
                ],
            })
        ).toEqual({ allowed: false, reason: 'explicit-deny' });
    });

    it('uses exact matching and does not treat wildcard token scopes as grants', () => {
        expect(evaluate({ tokenPermissionIds: ['orders:order.*'] })).toEqual({
            allowed: false,
            reason: 'token-scope-not-granted',
        });
        expect(evaluate({ tokenPermissionIds: ['orders:order.readAll'] })).toEqual({
            allowed: false,
            reason: 'token-scope-not-granted',
        });
    });
});
