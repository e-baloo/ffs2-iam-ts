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
import {
    evaluateMachineTokenAuthorization,
    type MachineTokenAuthorizationEvaluation,
} from './MachineTokenAuthorization';

const expectedAudience = 'https://api.example.test/orders';
const customerScope = { kind: 'customer', customerId: parseCustomerId('1000000001') } as const;
const permissionId = 'orders:order.read';
const roleId = 'orders-reader';

const baseEvaluation: MachineTokenAuthorizationEvaluation<string, string, string> = {
    principalId: 'service-principal-1',
    permissionId,
    scope: customerScope,
    tokenAudienceValues: [expectedAudience],
    expectedAudience,
    tokenPermissionIds: [permissionId],
    permissions: [{ id: permissionId, allowedScopes: ['customer'] }],
    roles: [{ id: roleId, scope: customerScope, permissionIds: [permissionId] }],
    assignments: [{ principalId: 'service-principal-1', roleId, scope: customerScope }],
};

const evaluate = (overrides: Partial<typeof baseEvaluation> = {}) =>
    evaluateMachineTokenAuthorization({ ...baseEvaluation, ...overrides });

describe('machine token authorization boundary composition', () => {
    it('allows only when exact audience, token scope, and current IAM RBAC all agree', () => {
        expect(evaluate()).toEqual({ allowed: true });
    });

    it('denies a mismatched or multi-resource audience before evaluating permissions', () => {
        expect(evaluate({ tokenAudienceValues: ['https://api.example.test/billing'] })).toEqual({
            allowed: false,
            reason: 'audience-not-exact',
        });
        expect(evaluate({ tokenAudienceValues: [expectedAudience, 'iam'] })).toEqual({
            allowed: false,
            reason: 'audience-not-exact',
        });
    });

    it('does not let matching audience or RBAC grant replace the token scope ceiling', () => {
        expect(evaluate({ tokenPermissionIds: ['orders:order.write'] })).toEqual({
            allowed: false,
            reason: 'token-scope-not-granted',
        });
    });

    it('does not let matching audience and scope replace current IAM RBAC', () => {
        expect(evaluate({ assignments: [] })).toEqual({
            allowed: false,
            reason: 'no-role-assignment',
        });
    });

    it('preserves explicit Deny precedence when audience and token scope match', () => {
        expect(evaluate({
            roles: [
                { id: 'reader', scope: customerScope, permissionIds: [permissionId] },
                { id: 'restricted', scope: customerScope, permissionIds: [], deniedPermissionIds: [permissionId] },
            ],
            assignments: [
                { principalId: 'service-principal-1', roleId: 'reader', scope: customerScope },
                { principalId: 'service-principal-1', roleId: 'restricted', scope: customerScope },
            ],
        })).toEqual({ allowed: false, reason: 'explicit-deny' });
    });
});
