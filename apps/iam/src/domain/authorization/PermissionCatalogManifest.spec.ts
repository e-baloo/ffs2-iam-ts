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

import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { parsePermissionCatalogManifest } from './PermissionCatalogManifest';

describe('permission catalog manifest', () => {
    it('validates the exact shape and canonicalizes PermissionId ordering before hashing', () => {
        const first = parsePermissionCatalogManifest({
            catalogNamespace: 'orders',
            catalogVersion: 4,
            resourceIdentifier: 'https://api.example.test/orders',
            permissionIds: ['orders:order.write', 'orders:order.read'],
        });
        const retry = parsePermissionCatalogManifest({
            resourceIdentifier: 'https://api.example.test/orders',
            permissionIds: ['orders:order.read', 'orders:order.write'],
            catalogVersion: 4,
            catalogNamespace: 'orders',
        });

        expect(first).toMatchObject({
            status: 'accepted',
            manifest: {
                catalogNamespace: 'orders',
                catalogVersion: 4,
                resourceIdentifier: 'https://api.example.test/orders',
                permissionIds: ['orders:order.read', 'orders:order.write'],
            },
        });
        expect(retry).toMatchObject({ status: 'accepted' });

        if (first.status !== 'accepted' || retry.status !== 'accepted') {
            throw new Error('Expected valid permission catalog manifests.');
        }

        expect(retry.canonicalJson).toBe(first.canonicalJson);
        expect(createHash('sha256').update(retry.canonicalJson).digest('hex')).toBe(
            createHash('sha256').update(first.canonicalJson).digest('hex')
        );
    });

    it.each([
        ['extra fields', { catalogNamespace: 'orders', catalogVersion: 1, resourceIdentifier: 'orders-api', permissionIds: [], extra: true }],
        ['invalid namespace', { catalogNamespace: 'Orders', catalogVersion: 1, resourceIdentifier: 'orders-api', permissionIds: [] }],
        ['reserved IAM namespace', { catalogNamespace: 'bc-iam', catalogVersion: 1, resourceIdentifier: 'orders-api', permissionIds: ['bc-iam:operator.manage'] }],
        ['invalid version', { catalogNamespace: 'orders', catalogVersion: 0, resourceIdentifier: 'orders-api', permissionIds: [] }],
        ['wildcard resource', { catalogNamespace: 'orders', catalogVersion: 1, resourceIdentifier: '*', permissionIds: [] }],
        ['permission from another namespace', { catalogNamespace: 'orders', catalogVersion: 1, resourceIdentifier: 'orders-api', permissionIds: ['billing:invoice.read'] }],
        ['duplicate permission', { catalogNamespace: 'orders', catalogVersion: 1, resourceIdentifier: 'orders-api', permissionIds: ['orders:read', 'orders:read'] }],
        ['wildcard permission', { catalogNamespace: 'orders', catalogVersion: 1, resourceIdentifier: 'orders-api', permissionIds: ['orders:*'] }],
    ])('rejects %s', (_description, manifest) => {
        expect(parsePermissionCatalogManifest(manifest)).toMatchObject({ status: 'rejected' });
    });
});
