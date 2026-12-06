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

import { z } from 'zod';

/** A SHA-256 digest of a high-entropy opaque refresh credential; never the credential itself. */
export const RefreshCredentialDigestSchema = z.string().regex(/^[0-9a-f]{64}(?![\s\S])/).brand<'RefreshCredentialDigest'>();

export type RefreshCredentialDigest = z.infer<typeof RefreshCredentialDigestSchema>;

/** Validates the persisted lookup form without echoing the rejected value. */
export const parseRefreshCredentialDigest = (value: string): RefreshCredentialDigest => {
    const parsed = RefreshCredentialDigestSchema.safeParse(value);

    if (!parsed.success) {
        throw new TypeError('Refresh credential digest is invalid.');
    }

    return parsed.data;
};
