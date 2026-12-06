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

import { createHash, randomBytes } from 'node:crypto';
import type { RefreshCredentialPort, IssuedRefreshCredential } from '../../../application/ports/RefreshCredentialPort';
import { parseRefreshCredentialDigest } from '../../../types/RefreshCredentialDigest';

const REFRESH_CREDENTIAL_BYTES = 32;

/** Issues 256-bit opaque credentials and provides only SHA-256 digests to persistence adapters. */
export class NodeRefreshCredentialAdapter implements RefreshCredentialPort {
    issue(): IssuedRefreshCredential {
        const value = randomBytes(REFRESH_CREDENTIAL_BYTES).toString('base64url');

        return Object.freeze({ value, digest: this.digest(value) });
    }

    digest(value: string) {
        if (!/^[A-Za-z0-9_-]{43}$/.test(value)) {
            throw new TypeError('Refresh credential is invalid.');
        }

        return parseRefreshCredentialDigest(createHash('sha256').update(value, 'utf8').digest('hex'));
    }
}
