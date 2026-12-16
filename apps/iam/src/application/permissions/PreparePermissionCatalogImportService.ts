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

import type { PermissionCatalogManifestDigestPort } from '../ports/PermissionCatalogManifestDigestPort';
import { parsePermissionCatalogManifest } from '../../domain/authorization/PermissionCatalogManifest';
import type {
    PermissionCatalogManifest,
    PermissionCatalogManifestParseResult,
} from '../../domain/authorization/PermissionCatalogManifest';

export type PreparePermissionCatalogImportResult =
    | Readonly<{ status: 'prepared'; manifest: PermissionCatalogManifest; manifestSha256: string }>
    | Extract<PermissionCatalogManifestParseResult, { status: 'rejected' }>
    | Readonly<{ status: 'temporarily-unavailable' }>;

const TEMPORARILY_UNAVAILABLE: PreparePermissionCatalogImportResult = Object.freeze({
    status: 'temporarily-unavailable',
});

/** Validates and fingerprints a catalog manifest; this does not authorize or persist an import. */
export class PreparePermissionCatalogImportService {
    constructor(private readonly digests: PermissionCatalogManifestDigestPort) {}

    execute(input: unknown): PreparePermissionCatalogImportResult {
        const parsed = parsePermissionCatalogManifest(input);

        if (parsed.status !== 'accepted') {
            return parsed;
        }

        let manifestSha256: string;

        try {
            manifestSha256 = this.digests.sha256Hex(parsed.canonicalJson);
        } catch {
            return TEMPORARILY_UNAVAILABLE;
        }

        if (!/^[0-9a-f]{64}(?![\s\S])/.test(manifestSha256)) {
            return TEMPORARILY_UNAVAILABLE;
        }

        return Object.freeze({ status: 'prepared', manifest: parsed.manifest, manifestSha256 });
    }
}
