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
import { resolveMachineTokenScopeCeiling } from './MachineTokenScopeCeiling';

const approvedPermissionIdsForReceivingBc = ['orders:order.read', 'orders:order.write'];

describe('machine token PermissionId scope ceiling', () => {
    it('accepts a requested subset of one approved receiving-BC catalog without granting authorization', () => {
        expect(resolveMachineTokenScopeCeiling({
            requestedPermissionIds: ['orders:order.read'],
            approvedPermissionIdsForReceivingBc,
        })).toEqual({ status: 'accepted', permissionIds: ['orders:order.read'] });
    });

    it('accepts an empty ceiling and does not infer a default permission set', () => {
        expect(resolveMachineTokenScopeCeiling({
            requestedPermissionIds: [],
            approvedPermissionIdsForReceivingBc,
        })).toEqual({ status: 'accepted', permissionIds: [] });
    });

    it('rejects unknown and wildcard permissions instead of silently filtering or expanding them', () => {
        expect(resolveMachineTokenScopeCeiling({
            requestedPermissionIds: ['orders:order.read', 'orders:customer.export'],
            approvedPermissionIdsForReceivingBc,
        })).toEqual({ status: 'rejected', reason: 'permission-not-approved' });

        expect(resolveMachineTokenScopeCeiling({
            requestedPermissionIds: ['orders:order.*'],
            approvedPermissionIdsForReceivingBc,
        })).toEqual({ status: 'rejected', reason: 'invalid-requested-permission' });

        expect(resolveMachineTokenScopeCeiling({
            requestedPermissionIds: ['Orders:order.read'],
            approvedPermissionIdsForReceivingBc,
        })).toEqual({ status: 'rejected', reason: 'invalid-requested-permission' });

        expect(resolveMachineTokenScopeCeiling({
            requestedPermissionIds: [''],
            approvedPermissionIdsForReceivingBc,
        })).toEqual({ status: 'rejected', reason: 'invalid-requested-permission' });
    });

    it('fails closed on malformed or ambiguous approved catalogs', () => {
        expect(resolveMachineTokenScopeCeiling({
            requestedPermissionIds: ['orders:order.read'],
            approvedPermissionIdsForReceivingBc: ['orders:order.*'],
        })).toEqual({ status: 'rejected', reason: 'invalid-approved-catalog' });

        expect(resolveMachineTokenScopeCeiling({
            requestedPermissionIds: ['orders:order.read'],
            approvedPermissionIdsForReceivingBc: ['Orders:order.read'],
        })).toEqual({ status: 'rejected', reason: 'invalid-approved-catalog' });

        expect(resolveMachineTokenScopeCeiling({
            requestedPermissionIds: ['orders:order.read'],
            approvedPermissionIdsForReceivingBc: ['orders:order.read', 'orders:order.read'],
        })).toEqual({ status: 'rejected', reason: 'invalid-approved-catalog' });
    });

    it('returns an immutable snapshot, not the caller-owned request array', () => {
        const requestedPermissionIds = ['orders:order.read'];
        const result = resolveMachineTokenScopeCeiling({
            requestedPermissionIds,
            approvedPermissionIdsForReceivingBc,
        });

        requestedPermissionIds.push('orders:order.write');

        expect(result).toEqual({ status: 'accepted', permissionIds: ['orders:order.read'] });
        if (result.status === 'accepted') {
            expect(Object.isFrozen(result.permissionIds)).toBe(true);
        }
    });
});
