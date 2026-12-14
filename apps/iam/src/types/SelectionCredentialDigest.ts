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

/** SHA-256 lookup digest for a high-entropy selection ticket or browser binding. */
export const SelectionCredentialDigestSchema = z.string().regex(/^[0-9a-f]{64}(?![\s\S])/).brand<'SelectionCredentialDigest'>();

export type SelectionCredentialDigest = z.infer<typeof SelectionCredentialDigestSchema>;

export const parseSelectionCredentialDigest = (value: string): SelectionCredentialDigest => {
    const parsed = SelectionCredentialDigestSchema.safeParse(value);

    if (!parsed.success) {
        throw new TypeError('Selection credential digest is invalid.');
    }

    return parsed.data;
};
