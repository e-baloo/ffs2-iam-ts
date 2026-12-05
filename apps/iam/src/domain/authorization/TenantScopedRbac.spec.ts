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
import { createCustomerMembership, createTenantMembership } from '../memberships';
import { parseCustomerId, parseTenantId } from '../identifiers';
import {
    createCustomerLifecycle,
    createTenantKey,
    createTenantLifecycle,
} from '../organization';
import {
    evaluateMultiTenantScopedRbac,
    evaluateTenantScopedRbac,
    type MultiTenantScopedRbacEvaluation,
    type TenantScopedRbacEvaluation,
} from './TenantScopedRbac';

const customerAlpha = parseCustomerId('1000000001');
const customerBeta = parseCustomerId('1000000002');
const paris = parseTenantId('paris');
const lyon = parseTenantId('lyon');
const principalId = 'user-1';
const permissionId = 'orders.read';

const parisKey = createTenantKey(customerAlpha, paris);
const lyonKey = createTenantKey(customerAlpha, lyon);
const parisScope = { kind: 'tenant', tenantKey: parisKey } as const;
const lyonScope = { kind: 'tenant', tenantKey: lyonKey } as const;
const customerMembership = createCustomerMembership(principalId, customerAlpha, 'active');

const baseSingleEvaluation: TenantScopedRbacEvaluation<string, string, string> = {
    principalId,
    permissionId,
    customerMembership,
    tenantMembership: createTenantMembership(principalId, parisKey),
    customer: createCustomerLifecycle(customerAlpha, 'active'),
    tenant: createTenantLifecycle(parisKey, 'active'),
    permissions: [{ id: permissionId, allowedScopes: ['tenant'] }],
    roles: [{ id: 'paris-reader', scope: parisScope, permissionIds: [permissionId] }],
    assignments: [{ principalId, roleId: 'paris-reader', scope: parisScope }],
};

const evaluateSingle = (overrides: Partial<typeof baseSingleEvaluation> = {}) =>
    evaluateTenantScopedRbac({ ...baseSingleEvaluation, ...overrides });

const multiBase: MultiTenantScopedRbacEvaluation<string, string, string> = {
    principalId,
    permissionId,
    customerMembership,
    customer: createCustomerLifecycle(customerAlpha, 'active'),
    targets: [
        {
            tenantMembership: createTenantMembership(principalId, parisKey),
            tenant: createTenantLifecycle(parisKey, 'active'),
        },
        {
            tenantMembership: createTenantMembership(principalId, lyonKey),
            tenant: createTenantLifecycle(lyonKey, 'active'),
        },
    ],
    permissions: [{ id: permissionId, allowedScopes: ['tenant'] }],
    roles: [
        { id: 'paris-reader', scope: parisScope, permissionIds: [permissionId] },
        { id: 'lyon-reader', scope: lyonScope, permissionIds: [permissionId] },
    ],
    assignments: [
        { principalId, roleId: 'paris-reader', scope: parisScope },
        { principalId, roleId: 'lyon-reader', scope: lyonScope },
    ],
};

const evaluateMulti = (overrides: Partial<typeof multiBase> = {}) =>
    evaluateMultiTenantScopedRbac({ ...multiBase, ...overrides });

describe('tenant-scoped RBAC decision', () => {
    it('requires an active related membership and an exact tenant-scoped role grant', () => {
        expect(evaluateSingle()).toEqual({ allowed: true });
    });

    it('denies when customer membership, tenant membership, or organization lifecycle is unavailable', () => {
        expect(
            evaluateSingle({
                customerMembership: createCustomerMembership(principalId, customerAlpha, 'suspended'),
            })
        ).toEqual({ allowed: false, reason: 'membership-unavailable' });
        expect(
            evaluateSingle({
                tenantMembership: createTenantMembership('another-user', parisKey),
            })
        ).toEqual({ allowed: false, reason: 'membership-unavailable' });
        expect(
            evaluateSingle({
                tenantMembership: createTenantMembership(principalId, createTenantKey(customerAlpha, lyon)),
            })
        ).toEqual({ allowed: false, reason: 'membership-unavailable' });
        expect(
            evaluateSingle({
                customer: createCustomerLifecycle(customerAlpha, 'suspended'),
            })
        ).toEqual({ allowed: false, reason: 'membership-unavailable' });
        expect(
            evaluateSingle({
                tenant: createTenantLifecycle(parisKey, 'deleted'),
            })
        ).toEqual({ allowed: false, reason: 'membership-unavailable' });
    });

    it('denies a customer membership that does not belong to the requested principal or tenant customer', () => {
        expect(
            evaluateSingle({
                customerMembership: createCustomerMembership('another-user', customerAlpha, 'active'),
            })
        ).toEqual({ allowed: false, reason: 'membership-unavailable' });
        expect(
            evaluateSingle({
                customerMembership: createCustomerMembership(principalId, customerBeta, 'active'),
            })
        ).toEqual({ allowed: false, reason: 'membership-unavailable' });
    });

    it('uses the RBAC default-deny result after membership prerequisites pass', () => {
        expect(evaluateSingle({ assignments: [] })).toEqual({
            allowed: false,
            reason: 'no-role-assignment',
        });
    });

    it('applies a role-attached Deny at the same exact tenant scope', () => {
        expect(
            evaluateSingle({
                roles: [
                    {
                        id: 'paris-reader',
                        scope: parisScope,
                        permissionIds: [permissionId],
                        deniedPermissionIds: [permissionId],
                    },
                ],
            })
        ).toEqual({ allowed: false, reason: 'explicit-deny' });
    });
});

describe('multi-tenant scoped RBAC decision', () => {
    it('allows only when every requested tenant independently passes membership and RBAC checks', () => {
        expect(evaluateMulti()).toEqual({ allowed: true });
    });

    it('denies the entire request if one tenant lacks its explicit role assignment', () => {
        expect(
            evaluateMulti({
                assignments: [multiBase.assignments[0]!],
            })
        ).toEqual({ allowed: false, reason: 'target-denied' });
    });

    it('denies the entire multi-tenant request when one target has an applicable role Deny', () => {
        expect(
            evaluateMulti({
                roles: [
                    ...multiBase.roles,
                    { id: 'lyon-deny', scope: lyonScope, permissionIds: [], deniedPermissionIds: [permissionId] },
                ],
                assignments: [
                    ...multiBase.assignments,
                    { principalId, roleId: 'lyon-deny', scope: lyonScope },
                ],
            })
        ).toEqual({ allowed: false, reason: 'target-denied' });
    });

    it('rejects empty or mixed-customer target sets', () => {
        expect(evaluateMulti({ targets: [] })).toEqual({
            allowed: false,
            reason: 'empty-targets',
        });
        expect(
            evaluateMulti({
                targets: [
                    ...multiBase.targets,
                    {
                        tenantMembership: createTenantMembership(
                            principalId,
                            createTenantKey(customerBeta, paris)
                        ),
                        tenant: createTenantLifecycle(createTenantKey(customerBeta, paris), 'active'),
                    },
                ],
            })
        ).toEqual({ allowed: false, reason: 'mixed-customers' });
    });
});
