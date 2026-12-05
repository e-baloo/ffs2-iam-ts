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

    it('satisfies all-or-nothing behavior across finite target lists and per-target decisions', () => {
        const targetPool = [
            createTenantKey(alpha, paris),
            createTenantKey(alpha, lyon),
            createTenantKey(beta, paris),
            createTenantKey(beta, lyon),
        ];
        const targetLists: typeof targetPool[] = [[]];

        for (let length = 1; length <= 3; length += 1) {
            const previousLists = targetLists.filter(targets => targets.length === length - 1);

            for (const previous of previousLists) {
                for (const target of targetPool) {
                    targetLists.push([...previous, target]);
                }
            }
        }

        let combinations = 0;

        for (const targets of targetLists) {
            for (let allowedTargetMask = 0; allowedTargetMask < 16; allowedTargetMask += 1) {
                const calls: Array<Readonly<{ customerId: string; tenantId: string; index: number }>> = [];
                const firstTarget = targets[0];
                const sameCustomer =
                    firstTarget !== undefined && targets.every(target => target.customerId === firstTarget.customerId);
                const expected =
                    targets.length === 0
                        ? { allowed: false as const, reason: 'empty-targets' as const }
                        : !sameCustomer
                          ? { allowed: false as const, reason: 'mixed-customers' as const }
                          : targets.every(target => {
                                const targetIndex = targetPool.findIndex(
                                    candidate =>
                                        candidate.customerId === target.customerId &&
                                        candidate.tenantId === target.tenantId
                                );

                                return (allowedTargetMask & (1 << targetIndex)) !== 0;
                            })
                            ? { allowed: true as const }
                            : { allowed: false as const, reason: 'target-denied' as const };

                expect(
                    evaluateAllTenantTargets(targets, (target, index) => {
                        calls.push({
                            customerId: target.customerId,
                            tenantId: target.tenantId,
                            index,
                        });

                        const targetIndex = targetPool.findIndex(
                            candidate =>
                                candidate.customerId === target.customerId &&
                                candidate.tenantId === target.tenantId
                        );

                        return (allowedTargetMask & (1 << targetIndex)) !== 0;
                    })
                ).toEqual(expected);

                expect(calls).toEqual(
                    sameCustomer
                        ? targets.map((target, index) => ({
                              customerId: target.customerId,
                              tenantId: target.tenantId,
                              index,
                          }))
                        : []
                );
                combinations += 1;
            }
        }

        expect(targetLists).toHaveLength(85);
        expect(combinations).toBe(1_360);
    });
});
