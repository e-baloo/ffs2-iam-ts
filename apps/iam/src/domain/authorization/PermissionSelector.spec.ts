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
import { isValidPermissionId, permissionSelectorMatches } from './PermissionSelector';

describe('permission selector matching', () => {
    it('matches only an exact, well-formed identifier', () => {
        expect(permissionSelectorMatches('orders:order.read', 'orders:order.read')).toBe(true);
        expect(permissionSelectorMatches('orders:order.read', 'orders:order.write')).toBe(false);
        expect(permissionSelectorMatches('orders:order.read', 'orders:order:read')).toBe(false);
        expect(permissionSelectorMatches('permission-a', 'permission-a')).toBe(true);
        expect(permissionSelectorMatches('orders::order.read', 'orders::order.read')).toBe(false);
    });

    it('does not interpret wildcard or prefix syntax as a grant', () => {
        expect(permissionSelectorMatches('orders:*.read', 'orders:order.read')).toBe(false);
        expect(permissionSelectorMatches('orders:*.read', 'orders:*.read')).toBe(false);
        expect(permissionSelectorMatches('orders:order-*', 'orders:order-create')).toBe(false);
        expect(permissionSelectorMatches('*:order.read', 'orders:order.read')).toBe(false);
    });

    it('rejects malformed permission paths', () => {
        for (const permissionId of [
            '',
            'orders::order.read',
            'orders:order.read.',
            'Orders:order.read',
            'orders:two--hyphens.read',
            'orders:leading-.read',
            'orders:trailing-.read',
            'orders:field_name.read',
            'orders:order.read ',
            'orders:order.read\n',
            'orders:élément.read',
        ]) {
            expect(isValidPermissionId(permissionId), permissionId).toBe(false);
            expect(permissionSelectorMatches(permissionId, permissionId), permissionId).toBe(false);
        }
    });

    it('validates the shared lexical form without imposing BC-specific arity or length', () => {
        expect(isValidPermissionId('permission-a')).toBe(true);
        expect(isValidPermissionId('orders:order.read')).toBe(true);
        expect(isValidPermissionId('ci:aws-ec2-instance:fields:status.read')).toBe(true);
    });

    it('rejects non-string runtime values without coercion', () => {
        for (const value of [undefined, null, 17, Symbol('permission')]) {
            expect(isValidPermissionId(value)).toBe(false);
        }
    });
});
