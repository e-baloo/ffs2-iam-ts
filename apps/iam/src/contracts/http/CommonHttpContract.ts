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
import type { HttpResponseContract } from './HttpOperationContract';

/** The only error body shape: a stable machine code, never a message, detail or echoed input. */
export const HttpErrorBodySchema = z.strictObject({ error: z.string().min(1) });

/** ADR-029 query: both optional, both plain decimal strings; the bounds are enforced by the route, never clamped. */
export const NumberedPageQuerySchema = z.strictObject({
    page: z
        .string()
        .regex(/^[1-9][0-9]{0,8}$/)
        .optional()
        .describe('1-based page number, 1 to 1000000; default 1. Out-of-range values are rejected with 400, never clamped.'),
    page_size: z
        .string()
        .regex(/^[1-9][0-9]{0,8}$/)
        .optional()
        .describe('Items per page, 10 to 100; default 25. Out-of-range values are rejected with 400, never clamped.'),
});

export const numberedPageSchema = <TItem extends z.ZodType>(item: TItem) =>
    z.strictObject({
        items: z.array(item),
        pagination: z.strictObject({
            page: z.number().int().min(1),
            page_size: z.number().int().min(10).max(100),
            total_items: z.number().int().min(0),
            total_pages: z.number().int().min(0),
        }),
    });

const error = (description: string, headers?: Readonly<Record<string, string>>): HttpResponseContract => ({
    description,
    schema: HttpErrorBodySchema,
    ...(headers === undefined ? {} : { headers }),
});

/** Answers every `PlatformOperatorGuard` route can give before its handler runs. */
export const platformOperatorGuardResponses = (requireRecentProof: boolean): Readonly<Record<number, HttpResponseContract>> => ({
    401: error('No valid operator access token.', { 'WWW-Authenticate': 'Always `Bearer`.' }),
    403: error(
        requireRecentProof
            ? 'Lost authority, or the proof is not recent enough (`recent-proof-required`).'
            : 'The operator authorizer refused the caller.'
    ),
    404: error('The caller is authenticated but is not an active platform operator (indistinguishable from an unknown route).'),
    503: error('The operator authorizer is unavailable or failed; no detail is given.'),
});
