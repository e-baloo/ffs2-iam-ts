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
import { sameAuthorizationScope } from './AuthorizationScope';
import {
    evaluateScopedRolePermission,
    type ScopedRbacDecision,
    type ScopedRbacEvaluation,
} from './ScopedRbac';

const customerAlpha = parseCustomerId('1000000001');
const customerBeta = parseCustomerId('1000000002');
const tenantParis = parseTenantId('paris');
const tenantLyon = parseTenantId('lyon');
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

    it('lets an exact Deny on any assigned role override Allow grants from all assigned roles', () => {
        expect(
            evaluate({
                roles: [
                    { id: 'reader', scope: customerScope, permissionIds: [permissionId] },
                    { id: 'restricted', scope: customerScope, permissionIds: [], deniedPermissionIds: [permissionId] },
                ],
                assignments: [
                    { principalId: 'principal-a', roleId: 'reader', scope: customerScope },
                    { principalId: 'principal-a', roleId: 'restricted', scope: customerScope },
                ],
            })
        ).toEqual({ allowed: false, reason: 'explicit-deny' });
    });

    it('matches role permission selectors against concrete catalog permissions', () => {
        expect(
            evaluate({
                permissionId: 'orders:order.read',
                permissions: [{ id: 'orders:order.read', allowedScopes: ['customer'] }],
                roles: [{ id: roleId, scope: customerScope, permissionIds: ['orders:*.read'] }],
            })
        ).toEqual({ allowed: true });

        expect(
            evaluate({
                permissionId: 'ci:aws-ec2-instance:fields:status.update',
                permissions: [
                    {
                        id: 'ci:aws-ec2-instance:fields:status.update',
                        allowedScopes: ['customer'],
                    },
                ],
                roles: [
                    {
                        id: roleId,
                        scope: customerScope,
                        permissionIds: ['ci:aws-*:fields:status.update'],
                    },
                ],
            })
        ).toEqual({ allowed: true });
    });

    it('applies a matching Deny selector over an Allow selector from another assigned role', () => {
        expect(
            evaluate({
                permissionId: 'ci:aws-ec2-instance:fields:status.update',
                permissions: [
                    {
                        id: 'ci:aws-ec2-instance:fields:status.update',
                        allowedScopes: ['customer'],
                    },
                ],
                roles: [
                    {
                        id: 'reader',
                        scope: customerScope,
                        permissionIds: ['ci:*:*:*.update'],
                    },
                    {
                        id: 'restricted',
                        scope: customerScope,
                        permissionIds: [],
                        deniedPermissionIds: ['ci:aws-*:fields:status.update'],
                    },
                ],
                assignments: [
                    { principalId: 'principal-a', roleId: 'reader', scope: customerScope },
                    { principalId: 'principal-a', roleId: 'restricted', scope: customerScope },
                ],
            })
        ).toEqual({ allowed: false, reason: 'explicit-deny' });
    });

    it('does not treat a Deny as a grant or match an unrelated exact permission identifier', () => {
        expect(
            evaluate({
                roles: [
                    {
                        id: roleId,
                        scope: customerScope,
                        permissionIds: [],
                        deniedPermissionIds: ['permission-b'],
                    },
                ],
            })
        ).toEqual({ allowed: false, reason: 'permission-not-in-role' });

        expect(
            evaluate({
                roles: [
                    { id: 'reader', scope: customerScope, permissionIds: [permissionId] },
                    { id: 'restricted', scope: customerScope, permissionIds: [], deniedPermissionIds: ['permission-b'] },
                ],
                assignments: [
                    { principalId: 'principal-a', roleId: 'reader', scope: customerScope },
                    { principalId: 'principal-a', roleId: 'restricted', scope: customerScope },
                ],
            })
        ).toEqual({ allowed: true });
    });

    it('satisfies scoped Allow prerequisites across the finite role, assignment and scope combinations', () => {
        const scopes = [
            { kind: 'platform' },
            { kind: 'customer', customerId: customerAlpha },
            { kind: 'customer', customerId: customerBeta },
            { kind: 'tenant', tenantKey: createTenantKey(customerAlpha, tenantParis) },
            { kind: 'tenant', tenantKey: createTenantKey(customerAlpha, tenantLyon) },
            { kind: 'tenant', tenantKey: createTenantKey(customerBeta, tenantParis) },
        ] as const;
        const scopeLevels = ['platform', 'customer', 'tenant'] as const;
        let combinations = 0;

        for (const requestedScope of scopes) {
            for (let allowedScopeMask = 0; allowedScopeMask < 8; allowedScopeMask += 1) {
                const allowedScopes = scopeLevels.filter((_, index) => (allowedScopeMask & (1 << index)) !== 0);

                for (const principalMatches of [false, true]) {
                    for (let assignmentScopeIndex = -1; assignmentScopeIndex < scopes.length; assignmentScopeIndex += 1) {
                        const assignmentScope = assignmentScopeIndex < 0 ? undefined : scopes[assignmentScopeIndex];

                        for (const roleScope of scopes) {
                            for (const roleContainsPermission of [false, true]) {
                                for (const matchingRoleCount of [0, 1, 2]) {
                                    const assignments =
                                        assignmentScope === undefined
                                            ? []
                                            : [
                                                  {
                                                      principalId: principalMatches ? 'principal-a' : 'principal-b',
                                                      roleId,
                                                      scope: assignmentScope,
                                                  },
                                              ];
                                    const roles = Array.from({ length: matchingRoleCount }, () => ({
                                        id: roleId,
                                        scope: roleScope,
                                        permissionIds: roleContainsPermission ? [permissionId] : [],
                                    }));

                                    let expected: ScopedRbacDecision;

                                    if (!allowedScopes.includes(requestedScope.kind)) {
                                        expected = { allowed: false, reason: 'permission-scope-not-allowed' };
                                    } else if (
                                        assignmentScope === undefined ||
                                        !principalMatches ||
                                        !sameAuthorizationScope(assignmentScope, requestedScope)
                                    ) {
                                        expected = { allowed: false, reason: 'no-role-assignment' };
                                    } else if (matchingRoleCount !== 1) {
                                        expected = { allowed: false, reason: 'invalid-role-assignment' };
                                    } else if (
                                        !sameAuthorizationScope(roleScope, assignmentScope) ||
                                        !sameAuthorizationScope(roleScope, requestedScope)
                                    ) {
                                        expected = { allowed: false, reason: 'invalid-role-assignment' };
                                    } else if (!roleContainsPermission) {
                                        expected = { allowed: false, reason: 'permission-not-in-role' };
                                    } else {
                                        expected = { allowed: true };
                                    }

                                    expect(
                                        evaluateScopedRolePermission({
                                            principalId: 'principal-a',
                                            permissionId,
                                            scope: requestedScope,
                                            permissions: [{ id: permissionId, allowedScopes }],
                                            roles,
                                            assignments,
                                        })
                                    ).toEqual(expected);
                                    combinations += 1;
                                }
                            }
                        }
                    }
                }
            }
        }

        expect(combinations).toBe(24_192);
    });

    it('preserves explicit-Deny precedence under seeded role permutations and unrelated grants', () => {
        const scopes = [
            { kind: 'platform' },
            { kind: 'customer', customerId: customerAlpha },
            { kind: 'customer', customerId: customerBeta },
            { kind: 'tenant', tenantKey: createTenantKey(customerAlpha, tenantParis) },
            { kind: 'tenant', tenantKey: createTenantKey(customerAlpha, tenantLyon) },
            { kind: 'tenant', tenantKey: createTenantKey(customerBeta, tenantParis) },
        ] as const;
        let seed = 0x5eed_2026;
        const random = () => {
            seed = (Math.imul(seed, 1_664_525) + 1_013_904_223) >>> 0;
            return seed / 0x1_0000_0000;
        };
        const pick = <T>(values: readonly T[]): T => {
            const value = values[Math.floor(random() * values.length)];

            if (value === undefined) {
                throw new Error('Cannot pick a value from an empty collection.');
            }

            return value;
        };
        const shuffle = <T>(values: readonly T[]): T[] => {
            const result = [...values];

            for (let index = result.length - 1; index > 0; index -= 1) {
                const otherIndex = Math.floor(random() * (index + 1));
                [result[index], result[otherIndex]] = [result[otherIndex]!, result[index]!];
            }

            return result;
        };

        for (let sample = 0; sample < 512; sample += 1) {
            const requestedScope = pick(scopes);
            const matchingRoleCount = 1 + Math.floor(random() * 12);
            const roleFlags = Array.from({ length: matchingRoleCount }, () => ({
                grants: random() < 0.5,
                denies: random() < 0.25,
            }));
            const matchingRoles = roleFlags.map((flags, index) => ({
                id: `matching-${sample}-${index}`,
                scope: requestedScope,
                permissionIds: flags.grants ? [permissionId] : [],
                deniedPermissionIds: flags.denies ? [permissionId] : [],
            }));
            const matchingAssignments = matchingRoles.map(role => ({
                principalId: 'principal-a',
                roleId: role.id,
                scope: requestedScope,
            }));
            const unrelatedScope = scopes.find(scope => !sameAuthorizationScope(scope, requestedScope))!;
            const irrelevantRole = {
                id: `irrelevant-${sample}`,
                scope: unrelatedScope,
                permissionIds: [permissionId],
                deniedPermissionIds: [permissionId],
            };
            const roles = [...matchingRoles, irrelevantRole];
            const assignments = [
                ...matchingAssignments,
                { principalId: 'principal-b', roleId: irrelevantRole.id, scope: requestedScope },
                { principalId: 'principal-a', roleId: irrelevantRole.id, scope: unrelatedScope },
            ];
            const expected: ScopedRbacDecision = roleFlags.some(flags => flags.denies)
                ? { allowed: false, reason: 'explicit-deny' }
                : roleFlags.some(flags => flags.grants)
                  ? { allowed: true }
                  : { allowed: false, reason: 'permission-not-in-role' };
            const evaluation: ScopedRbacEvaluation<string, string, string> = {
                principalId: 'principal-a',
                permissionId,
                scope: requestedScope,
                permissions: [{ id: permissionId, allowedScopes: [requestedScope.kind] }],
                roles,
                assignments,
            };

            expect(evaluateScopedRolePermission(evaluation), `seeded sample ${sample}`).toEqual(expected);
            expect(
                evaluateScopedRolePermission({
                    ...evaluation,
                    roles: shuffle(roles),
                    assignments: shuffle(assignments),
                }),
                `permuted seeded sample ${sample}`
            ).toEqual(expected);
        }
    });
});
