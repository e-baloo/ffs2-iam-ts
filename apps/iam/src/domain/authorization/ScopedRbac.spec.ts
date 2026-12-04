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
import { parseCustomerId, parseTenantId } from '../identifiers';
import { createTenantKey } from '../organization';
import { evaluateScopedRolePermission, type ScopedRbacEvaluation } from './ScopedRbac';

const customerAlpha = parseCustomerId('1000000001');
const customerBeta = parseCustomerId('1000000002');
const tenantParis = parseTenantId('paris');
const permissionId = 'permission-a';
const roleId = 'role-a';
const customerScope = { kind: 'customer', customerId: customerAlpha } as const;
const tenantScope = {
    kind: 'tenant',
    tenantKey: createTenantKey(customerAlpha, tenantParis),
} as const;

const baseEvaluation: ScopedRbacEvaluation<string, string, string> = {
    principalId: 'principal-a',
    permissionId,
    scope: customerScope,
    permissions: [{ id: permissionId, allowedScopes: ['customer'] }],
    roles: [{ id: roleId, scope: customerScope, permissionIds: [permissionId] }],
    assignments: [{ principalId: 'principal-a', roleId, scope: customerScope }],
};

const evaluate = (overrides: Partial<typeof baseEvaluation> = {}) =>
    evaluateScopedRolePermission({ ...baseEvaluation, ...overrides });

describe('scoped RBAC decision', () => {
    it('allows only an explicitly assigned role at the exact requested scope', () => {
        expect(evaluate()).toEqual({ allowed: true });
    });

    it('defaults to deny for unknown permissions, unsupported permission scopes, and missing assignments', () => {
        expect(evaluate({ permissionId: 'unknown' })).toEqual({
            allowed: false,
            reason: 'unknown-permission',
        });
        expect(
            evaluate({ permissions: [{ id: permissionId, allowedScopes: ['tenant'] }] })
        ).toEqual({ allowed: false, reason: 'permission-scope-not-allowed' });
        expect(evaluate({ assignments: [] })).toEqual({
            allowed: false,
            reason: 'no-role-assignment',
        });
        expect(evaluate({ assignments: [{ principalId: 'principal-b', roleId, scope: customerScope }] })).toEqual({
            allowed: false,
            reason: 'no-role-assignment',
        });
    });

    it('does not inherit a customer assignment into a tenant scope', () => {
        expect(evaluate({ scope: tenantScope })).toEqual({
            allowed: false,
            reason: 'permission-scope-not-allowed',
        });

        expect(
            evaluate({
                scope: tenantScope,
                permissions: [{ id: permissionId, allowedScopes: ['customer', 'tenant'] }],
                roles: [{ id: roleId, scope: customerScope, permissionIds: [permissionId] }],
                assignments: [{ principalId: 'principal-a', roleId, scope: customerScope }],
            })
        ).toEqual({ allowed: false, reason: 'no-role-assignment' });
    });

    it('rejects assignments whose role is owned by a different concrete scope', () => {
        const otherCustomerScope = { kind: 'customer', customerId: customerBeta } as const;

        expect(
            evaluate({
                roles: [{ id: roleId, scope: otherCustomerScope, permissionIds: [permissionId] }],
            })
        ).toEqual({ allowed: false, reason: 'invalid-role-assignment' });
    });

    it('requires the role to contain the requested permission and rejects ambiguous permission catalogs', () => {
        expect(evaluate({ roles: [{ id: roleId, scope: customerScope, permissionIds: [] }] })).toEqual({
            allowed: false,
            reason: 'permission-not-in-role',
        });
        expect(
            evaluate({
                permissions: [
                    { id: permissionId, allowedScopes: ['customer'] },
                    { id: permissionId, allowedScopes: ['customer'] },
                ],
            })
        ).toEqual({ allowed: false, reason: 'ambiguous-permission' });
    });
});
