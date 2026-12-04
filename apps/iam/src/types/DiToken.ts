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

/** A canonical segment of a dependency-injection token key. */
const tokenSegmentSchema = z.string().regex(/^[a-z][a-z0-9]*(?:-[a-z0-9]+)*(?![\s\S])/);

/** Validated components of a framework-independent DI token key. */
export const DiTokenPartsSchema = z.strictObject({
    bc: tokenSegmentSchema,
    modules: z.array(tokenSegmentSchema).readonly().optional(),
    binding: tokenSegmentSchema,
});

/** Components used to construct one stable DI token identity. */
export type DiTokenParts = z.infer<typeof DiTokenPartsSchema>;

declare const diTokenType: unique symbol;

/** A compile-time association between a symbol and its dependency contract. */
export type DiToken<T> = symbol & {
    readonly [diTokenType]: T;
};

/** Validates token components and returns their canonical colon-separated key. */
export const createDiTokenKey = (parts: DiTokenParts): string => {
    const validated = DiTokenPartsSchema.parse(parts);
    return [validated.bc, ...(validated.modules ?? []), validated.binding].join(':');
};

/** Creates the globally registered symbol for a validated canonical token key. */
export const createDiToken = <T>(parts: DiTokenParts): DiToken<T> => Symbol.for(createDiTokenKey(parts)) as DiToken<T>;
