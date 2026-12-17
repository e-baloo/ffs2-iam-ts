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

/** A User id in a path: opaque, starts alphanumeric, 1-128 characters. */
export const USER_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
export const UserIdSchema = z.string().regex(USER_ID_PATTERN);

/** A role id in a customer-administration path: the same opaque shape; a role of another customer is one and the same 404. */
export const ROLE_ID_PATTERN = USER_ID_PATTERN;
export const RoleIdPathSchema = z.string().regex(ROLE_ID_PATTERN);

/** Opaque 256-bit values produced by the credential adapters (base64url, no padding): `state`, tickets, refresh credentials. */
export const OPAQUE_VALUE_PATTERN = /^[A-Za-z0-9_-]{43}$/;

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

export const errorResponse = (description: string, headers?: Readonly<Record<string, string>>): HttpResponseContract => ({
    description,
    schema: HttpErrorBodySchema,
    ...(headers === undefined ? {} : { headers }),
});

/** Answers every `PlatformOperatorGuard` route can give before its handler runs. */
export const platformOperatorGuardResponses = (requireRecentProof: boolean): Readonly<Record<number, HttpResponseContract>> => ({
    401: errorResponse('No valid operator access token.', { 'WWW-Authenticate': 'Always `Bearer`.' }),
    403: errorResponse(
        requireRecentProof
            ? 'Lost authority, or the proof is not recent enough (`recent-proof-required`).'
            : 'The operator authorizer refused the caller.'
    ),
    404: errorResponse(
        'The caller is authenticated but is not an active platform operator (indistinguishable from an unknown route).'
    ),
    503: errorResponse('The operator authorizer is unavailable or failed; no detail is given.'),
});

export const noContentResponse = (description: string): HttpResponseContract => ({ description });

/** The answers a handler adds to the guard's when it reads a JSON body. */
export const jsonBodyResponses = {
    400: errorResponse('The body is not exactly the documented shape; no detail is given.'),
    415: errorResponse('The request is not `application/json`.'),
} as const;

export const unavailableResponse = errorResponse('A use case failed or is not configured; no detail is given.');

const bearerChallenge = { 'WWW-Authenticate': 'Always `Bearer`.' } as const;

/** Answers every `CustomerOperationGuard` route can give before its handler runs (the customer comes from the token). */
export const customerOperationGuardResponses = (requireRecentProof: boolean): Readonly<Record<number, HttpResponseContract>> => ({
    400: errorResponse('The request is malformed (`invalid-request`).'),
    401: errorResponse('No valid customer access token.', bearerChallenge),
    403: errorResponse(
        requireRecentProof
            ? 'Not allowed (`forbidden`), or the passkey proof is older than five minutes (`recent-proof-required`).'
            : 'Not allowed (`forbidden`): the caller lacks the permission, or the session is no longer valid for it.'
    ),
    503: errorResponse('The authorizer is unavailable or failed; no detail is given.'),
});

/** `401` of a route that reads the Bearer token itself. */
export const unauthenticatedResponse = errorResponse('No valid access token (`unauthenticated`).', bearerChallenge);

/** What the mutation gate (`rejectUnsafeMutation`) answers before any credential is read. */
export const unsafeMutationResponses = {
    403: errorResponse('The `Origin` is not the configured one (`origin-not-allowed`).'),
    415: errorResponse('The request is not `application/json`.'),
    503: unavailableResponse,
} as const;

/** The body of a route that takes none: exactly `{}`. */
export const EmptyObjectBodySchema = z.strictObject({});

/** The tokens of a session answer; the refresh credential travels only in its `Set-Cookie`, never in a body. */
export const SessionTokensSchema = z.strictObject({
    accessToken: z.string().min(1),
    accessTokenExpiresAtMs: z.number().int().min(0),
});

export const setCookieHeader = (description: string): Readonly<Record<string, string>> => ({ 'Set-Cookie': description });
