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
import type { PermissionCatalogManifestDigestPort } from '../../../application/ports/PermissionCatalogManifestDigestPort';

/** Computes the approved SHA-256 hex digest over canonical UTF-8 manifest JSON. */
export class NodePermissionCatalogManifestDigestAdapter implements PermissionCatalogManifestDigestPort {
    sha256Hex(canonicalManifestJson: string): string {
        return createHash('sha256').update(canonicalManifestJson, 'utf8').digest('hex');
    }
}
