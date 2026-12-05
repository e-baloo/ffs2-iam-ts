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
import { evaluateAllTenantTargets } from './AllTenantTargets';
import {
    permissionAllowsScope,
    roleCanBeAssignedAtScope,
    sameAuthorizationScope,
    type AuthorizationScope,
} from './AuthorizationScope';

const alpha = parseCustomerId('1000000001');
const beta = parseCustomerId('1000000002');
const paris = parseTenantId('paris');
const lyon = parseTenantId('lyon');

const platformScope: AuthorizationScope = { kind: 'platform' };
const alphaScope: AuthorizationScope = { kind: 'customer', customerId: alpha };
const alphaParisScope: AuthorizationScope = {
    kind: 'tenant',
    tenantKey: createTenantKey(alpha, paris),
};

describe('authorization scope invariants', () => {
    it('compares concrete scope ownership without cross-level or cross-customer equivalence', () => {
        expect(sameAuthorizationScope(platformScope, { kind: 'platform' })).toBe(true);
        expect(sameAuthorizationScope(alphaScope, { kind: 'customer', customerId: alpha })).toBe(true);
        expect(sameAuthorizationScope(alphaScope, { kind: 'customer', customerId: beta })).toBe(false);
        expect(
            sameAuthorizationScope(alphaParisScope, {
                kind: 'tenant',
                tenantKey: createTenantKey(beta, paris),
            })
        ).toBe(false);
        expect(sameAuthorizationScope(alphaScope, alphaParisScope)).toBe(false);
    });

    it('requires permission scope compatibility and exact role-owner assignment scope', () => {
        expect(permissionAllowsScope(['tenant'], alphaParisScope)).toBe(true);
        expect(permissionAllowsScope(['customer'], alphaParisScope)).toBe(false);
        expect(roleCanBeAssignedAtScope(alphaScope, { kind: 'customer', customerId: alpha })).toBe(true);
        expect(roleCanBeAssignedAtScope(alphaScope, { kind: 'customer', customerId: beta })).toBe(false);
        expect(roleCanBeAssignedAtScope(alphaScope, alphaParisScope)).toBe(false);
    });

    it('compares every pair in the finite platform/customer/composite-tenant scope set without inheritance', () => {
        const scopes: AuthorizationScope[] = [
            platformScope,
            alphaScope,
            { kind: 'customer', customerId: beta },
            alphaParisScope,
            { kind: 'tenant', tenantKey: createTenantKey(alpha, lyon) },
            { kind: 'tenant', tenantKey: createTenantKey(beta, paris) },
        ];
        let comparisons = 0;

        for (const left of scopes) {
            for (const right of scopes) {
                const expected =
                    left.kind === right.kind &&
                    (left.kind === 'platform' ||
                        (left.kind === 'customer' &&
                            right.kind === 'customer' &&
                            left.customerId === right.customerId) ||
                        (left.kind === 'tenant' &&
                            right.kind === 'tenant' &&
                            left.tenantKey.customerId === right.tenantKey.customerId &&
                            left.tenantKey.tenantId === right.tenantKey.tenantId));

                expect(sameAuthorizationScope(left, right)).toBe(expected);
                expect(roleCanBeAssignedAtScope(left, right)).toBe(expected);
                comparisons += 1;
            }
        }

        expect(comparisons).toBe(36);
    });
});

describe('all-or-nothing multi-tenant target evaluation', () => {
    it('denies an empty target list without evaluating a permission check', () => {
        const checked: string[] = [];

        expect(
            evaluateAllTenantTargets([], target => {
                checked.push(target.tenantId);
                return true;
            })
        ).toEqual({
            allowed: false,
            reason: 'empty-targets',
        });
        expect(checked).toEqual([]);
    });

    it('rejects mixed-customer targets before evaluating any target', () => {
        const checked: string[] = [];

        expect(
            evaluateAllTenantTargets(
                [createTenantKey(alpha, paris), createTenantKey(beta, paris)],
                target => {
                    checked.push(target.tenantId);
                    return true;
                }
            )
        ).toEqual({ allowed: false, reason: 'mixed-customers' });
        expect(checked).toEqual([]);
    });

    it('evaluates every same-customer target and never returns partial authorization', () => {
        const targets = [createTenantKey(alpha, paris), createTenantKey(alpha, lyon)];
        const checked: string[] = [];

        expect(
            evaluateAllTenantTargets(targets, target => {
                checked.push(target.tenantId);
                return target.tenantId !== paris;
            })
        ).toEqual({ allowed: false, reason: 'target-denied' });
        expect(checked).toEqual(['paris', 'lyon']);
        expect(evaluateAllTenantTargets(targets, () => true)).toEqual({ allowed: true });
    });
});
