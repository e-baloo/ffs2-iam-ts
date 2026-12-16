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

import { describe, expect, it, vi } from 'vitest';
import { NodePermissionCatalogManifestDigestAdapter } from '../../adapters/outbound/crypto/NodePermissionCatalogManifestDigestAdapter';
import { PreparePermissionCatalogImportService } from './PreparePermissionCatalogImportService';

const manifest = Object.freeze({
    catalogNamespace: 'orders',
    catalogVersion: 4,
    resourceIdentifier: 'https://api.example.test/orders',
    permissionIds: Object.freeze(['orders:order.write', 'orders:order.read']),
});

describe('PreparePermissionCatalogImportService', () => {
    it('validates, canonicalizes, and fingerprints a manifest without persisting or authorizing it', () => {
        const service = new PreparePermissionCatalogImportService(new NodePermissionCatalogManifestDigestAdapter());
        const result = service.execute(manifest);
        const retry = service.execute({ ...manifest, permissionIds: [...manifest.permissionIds].reverse() });

        expect(result).toMatchObject({
            status: 'prepared',
            manifest: {
                catalogNamespace: 'orders',
                catalogVersion: 4,
                resourceIdentifier: 'https://api.example.test/orders',
                permissionIds: ['orders:order.read', 'orders:order.write'],
            },
        });
        expect(retry).toMatchObject({ status: 'prepared' });

        if (result.status !== 'prepared' || retry.status !== 'prepared') {
            throw new Error('Expected valid permission catalog manifests.');
        }

        expect(result.manifestSha256).toBe('15c1772cacb50b812544e521453778b4960564912cde63340253c7ba93a02581');
        expect(retry.manifestSha256).toBe(result.manifestSha256);
    });

    it('returns validation failures and hides digest implementation errors', () => {
        const service = new PreparePermissionCatalogImportService(new NodePermissionCatalogManifestDigestAdapter());
        expect(service.execute({ ...manifest, catalogVersion: 0 })).toMatchObject({
            status: 'rejected',
            reason: 'invalid-version',
        });

        const unavailable = new PreparePermissionCatalogImportService({
            sha256Hex: vi.fn(() => { throw new Error('private digest detail'); }),
        });
        expect(unavailable.execute(manifest)).toEqual({ status: 'temporarily-unavailable' });

        const invalidDigest = new PreparePermissionCatalogImportService({ sha256Hex: () => 'not-a-digest' });
        expect(invalidDigest.execute(manifest)).toEqual({ status: 'temporarily-unavailable' });
    });
});
