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
import { parseMachineTokenScope, serializeMachineTokenScope } from './MachineTokenScope';

describe('machine OAuth scope parsing', () => {
    it('parses a canonical space-delimited list of exact PermissionIds', () => {
        expect(parseMachineTokenScope('orders:order.read orders:order.write')).toEqual({
            status: 'accepted',
            permissionIds: ['orders:order.read', 'orders:order.write'],
        });
    });

    it.each([
        ['missing scope', undefined],
        ['empty scope', ''],
        ['leading space', ' orders:order.read'],
        ['trailing space', 'orders:order.read '],
        ['repeated separator', 'orders:order.read  orders:order.write'],
        ['tab separator', 'orders:order.read\torders:order.write'],
        ['duplicate permission', 'orders:order.read orders:order.read'],
        ['wildcard selector', 'orders:order.*'],
        ['invalid identifier', 'Orders:order.read'],
        ['oversized scope', `orders:${'x'.repeat(16_384)}`],
    ])('rejects %s', (_description, value) => {
        expect(parseMachineTokenScope(value).status).toBe('rejected');
    });

    it('serializes only a non-empty, unique list of valid PermissionIds', () => {
        expect(serializeMachineTokenScope(['orders:order.read', 'orders:order.write'])).toBe(
            'orders:order.read orders:order.write'
        );
        expect(serializeMachineTokenScope([])).toBeUndefined();
        expect(serializeMachineTokenScope(['orders:order.read', 'orders:order.read'])).toBeUndefined();
        expect(serializeMachineTokenScope(['orders:order.*'])).toBeUndefined();
    });
});
