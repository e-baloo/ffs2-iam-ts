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
import { permissionSelectorMatches } from './PermissionSelector';

describe('permission selector matching', () => {
    it('matches exact identifiers and requires the same path shape', () => {
        expect(permissionSelectorMatches('orders:order.read', 'orders:order.read')).toBe(true);
        expect(permissionSelectorMatches('orders:order.read', 'orders:order.write')).toBe(false);
        expect(permissionSelectorMatches('orders:order.read', 'orders:order:read')).toBe(false);
        expect(permissionSelectorMatches('permission-a', 'permission-a')).toBe(true);
    });

    it('matches whole selector segments but never the BC namespace', () => {
        expect(permissionSelectorMatches('orders:*.read', 'orders:order.read')).toBe(true);
        expect(permissionSelectorMatches('orders:*.read', 'orders:invoice.read')).toBe(true);
        expect(permissionSelectorMatches('orders:*.read', 'billing:order.read')).toBe(false);
        expect(permissionSelectorMatches('*:order.read', 'orders:order.read')).toBe(false);
        expect(permissionSelectorMatches('orders:*', 'orders:order')).toBe(true);
    });

    it('matches suffix-prefix selectors at different opaque path positions', () => {
        expect(permissionSelectorMatches('ci:aws-*:fields:status.update', 'ci:aws-ec2-instance:fields:status.update')).toBe(
            true
        );
        expect(permissionSelectorMatches('ci:aws-*.create', 'ci:aws-ec2-instance.create')).toBe(true);
        expect(permissionSelectorMatches('ci:aws-*.create', 'ci:gcp-instance.create')).toBe(false);
        expect(permissionSelectorMatches('ci:*:*:*.read', 'ci:aws-ec2-instance:relations:environment.read')).toBe(true);
    });

    it('rejects malformed or unsupported partial wildcard selectors', () => {
        for (const selector of [
            '',
            'orders::*.read',
            'orders:*.read.',
            '*:*.read',
            'orders:ord*r.read',
            'orders:*read',
            'orders:order-**.read',
        ]) {
            expect(permissionSelectorMatches(selector, 'orders:order.read'), selector).toBe(false);
        }

        expect(permissionSelectorMatches('orders:*.read', 'orders:*.read')).toBe(false);
    });
});
