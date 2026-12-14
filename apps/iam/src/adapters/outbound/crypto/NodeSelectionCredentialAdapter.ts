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
import type { IssuedSelectionCredential, SelectionCredentialPort } from '../../../application/ports/SelectionCredentialPort';
import { parseSelectionCredentialDigest } from '../../../types/SelectionCredentialDigest';

const SELECTION_CREDENTIAL_BYTES = 32;
const SELECTION_CREDENTIAL_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/** Issues 256-bit opaque values and returns only SHA-256 digests to persistence adapters. */
export class NodeSelectionCredentialAdapter implements SelectionCredentialPort {
    issue(): IssuedSelectionCredential {
        const value = randomBytes(SELECTION_CREDENTIAL_BYTES).toString('base64url');

        return Object.freeze({ value, digest: this.digest(value) });
    }

    digest(value: string) {
        if (!SELECTION_CREDENTIAL_PATTERN.test(value)) {
            throw new TypeError('Selection credential is invalid.');
        }

        return parseSelectionCredentialDigest(createHash('sha256').update(value, 'utf8').digest('hex'));
    }
}
