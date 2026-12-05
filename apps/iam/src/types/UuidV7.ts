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

const uuidV7Pattern = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}(?![\s\S])/i;

/** A UUID in the RFC UUIDv7 version and variant. Parsing preserves its input spelling. */
export const UuidV7Schema = z.string().regex(uuidV7Pattern).brand<'UuidV7'>();

/** An opaque UUIDv7 used for technical correlation, never as authorization evidence. */
export type UuidV7 = z.infer<typeof UuidV7Schema>;

/** Safe validation error that does not repeat the rejected value. */
export class InvalidUuidV7Error extends Error {
    constructor() {
        super('UUIDv7 is not valid.');
        this.name = 'InvalidUuidV7Error';
    }
}

/** Validates an externally supplied UUIDv7 without normalizing its representation. */
export const parseUuidV7 = (value: string): UuidV7 => {
    const parsed = UuidV7Schema.safeParse(value);

    if (!parsed.success) {
        throw new InvalidUuidV7Error();
    }

    return parsed.data;
};
