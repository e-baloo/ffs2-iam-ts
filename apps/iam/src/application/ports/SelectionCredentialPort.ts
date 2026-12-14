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

import type { SelectionCredentialDigest } from '../../types/SelectionCredentialDigest';

export interface IssuedSelectionCredential {
    /** High-entropy opaque value; only the trusted HTTP boundary may set it as a cookie. */
    readonly value: string;
    /** Persist only this digest, never `value`. */
    readonly digest: SelectionCredentialDigest;
}

/** Issues/digests high-entropy selection tickets and independent browser-binding values. */
export interface SelectionCredentialPort {
    issue(): IssuedSelectionCredential;
    digest(value: string): SelectionCredentialDigest;
}
