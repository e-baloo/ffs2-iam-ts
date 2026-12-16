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
import { planPermissionCatalogScopeApprovalReplacement } from './PermissionCatalogScopeApprovalReplacement';

const catalogPermissionIds = ['orders:order.read', 'orders:order.write', 'orders:order.cancel'];

const command = (overrides: Record<string, unknown> = {}) => ({
    catalogNamespace: 'orders',
    catalogPermissionIds,
    currentApprovedPermissionIds: ['orders:order.read', 'orders:order.write'],
    requestedPermissionIds: ['orders:order.cancel', 'orders:order.read'],
    ...overrides,
});

describe('permission catalog scope-approval replacement planning', () => {
    it('plans the full replacement and reports sorted additions and removals', () => {
        expect(planPermissionCatalogScopeApprovalReplacement(command())).toEqual({
            status: 'accepted',
            change: 'replace',
            permissionIds: ['orders:order.cancel', 'orders:order.read'],
            addedPermissionIds: ['orders:order.cancel'],
            removedPermissionIds: ['orders:order.write'],
        });
    });

    it('recognizes an order-independent exact retry as a no-op', () => {
        expect(
            planPermissionCatalogScopeApprovalReplacement(
                command({
                    currentApprovedPermissionIds: ['orders:order.write', 'orders:order.read'],
                    requestedPermissionIds: ['orders:order.read', 'orders:order.write'],
                })
            )
        ).toEqual({
            status: 'accepted',
            change: 'unchanged',
            permissionIds: ['orders:order.read', 'orders:order.write'],
            addedPermissionIds: [],
            removedPermissionIds: [],
        });
    });

    it('allows replacing the complete set with no approved PermissionIds', () => {
        expect(planPermissionCatalogScopeApprovalReplacement(command({ requestedPermissionIds: [] }))).toEqual({
            status: 'accepted',
            change: 'replace',
            permissionIds: [],
            addedPermissionIds: [],
            removedPermissionIds: ['orders:order.read', 'orders:order.write'],
        });
    });

    it.each([
        ['extra fields', command({ extra: true }), 'invalid-command'],
        ['reserved IAM namespace', command({ catalogNamespace: 'bc-iam' }), 'invalid-namespace'],
        ['duplicate catalog entries', command({ catalogPermissionIds: ['orders:order.read', 'orders:order.read'] }), 'invalid-catalog'],
        ['invalid stored approval', command({ currentApprovedPermissionIds: ['orders:missing'] }), 'invalid-current-approvals'],
        ['duplicate requested permission', command({ requestedPermissionIds: ['orders:order.read', 'orders:order.read'] }), 'invalid-request'],
        ['permission from another namespace', command({ requestedPermissionIds: ['billing:invoice.read'] }), 'invalid-request'],
        ['permission absent from imported catalog', command({ requestedPermissionIds: ['orders:order.archive'] }), 'permission-not-in-catalog'],
    ])('rejects %s without producing a partial plan', (_description, input, reason) => {
        expect(planPermissionCatalogScopeApprovalReplacement(input)).toEqual({ status: 'rejected', reason });
    });
});
