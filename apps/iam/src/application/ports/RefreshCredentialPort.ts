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

import type { RefreshCredentialDigest } from '../../types/RefreshCredentialDigest';

export interface IssuedRefreshCredential {
    /** High-entropy opaque value; return only to the trusted caller that will set the HttpOnly cookie. */
    readonly value: string;
    /** Persist only this digest, never `value`. */
    readonly digest: RefreshCredentialDigest;
}

/** Issues/digests high-entropy opaque credentials; never use it for passwords or other low-entropy secrets. */
export interface RefreshCredentialPort {
    issue(): IssuedRefreshCredential;
    digest(value: string): RefreshCredentialDigest;
}
