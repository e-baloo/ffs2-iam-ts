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
import { decidePermissionCatalogImport } from './PermissionCatalogImportDecision';

const DIGEST_A = 'a'.repeat(64);
const DIGEST_B = 'b'.repeat(64);

describe('permission catalog import revision decision', () => {
    it('applies new and higher versions and treats an exact version/hash retry as unchanged', () => {
        expect(decidePermissionCatalogImport(undefined, { catalogVersion: 1, manifestSha256: DIGEST_A })).toEqual({
            status: 'apply',
            change: 'created',
        });
        expect(
            decidePermissionCatalogImport(
                { catalogVersion: 2, manifestSha256: DIGEST_A },
                { catalogVersion: 3, manifestSha256: DIGEST_B }
            )
        ).toEqual({ status: 'apply', change: 'advanced' });
        expect(
            decidePermissionCatalogImport(
                { catalogVersion: 2, manifestSha256: DIGEST_A },
                { catalogVersion: 2, manifestSha256: DIGEST_A }
            )
        ).toEqual({ status: 'unchanged' });
    });

    it('rejects stale versions and same-version content conflicts', () => {
        expect(
            decidePermissionCatalogImport(
                { catalogVersion: 3, manifestSha256: DIGEST_A },
                { catalogVersion: 2, manifestSha256: DIGEST_B }
            )
        ).toEqual({ status: 'rejected', reason: 'revision-stale' });
        expect(
            decidePermissionCatalogImport(
                { catalogVersion: 3, manifestSha256: DIGEST_A },
                { catalogVersion: 3, manifestSha256: DIGEST_B }
            )
        ).toEqual({ status: 'rejected', reason: 'revision-conflict' });
    });

    it('rejects malformed or unsafe revisions', () => {
        expect(decidePermissionCatalogImport(undefined, { catalogVersion: Number.MAX_SAFE_INTEGER + 1, manifestSha256: DIGEST_A })).toEqual({
            status: 'rejected',
            reason: 'invalid-revision',
        });
        expect(decidePermissionCatalogImport(undefined, { catalogVersion: 1, manifestSha256: 'not-a-digest' })).toEqual({
            status: 'rejected',
            reason: 'invalid-revision',
        });
    });
});
