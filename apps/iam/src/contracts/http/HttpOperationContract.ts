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

import { SetMetadata } from '@nestjs/common';
import type { ZodType } from 'zod';

/** One documented answer of an operation; `schema` is the Zod schema of its JSON body, when it has one. */
export type HttpResponseContract = Readonly<{
    description: string;
    schema?: ZodType;
    /** Header name to a short description (names only; values are never part of a contract). */
    headers?: Readonly<Record<string, string>>;
    /** The body is `text/plain` (the human sign-in pages), not JSON; `schema` must then be absent. */
    plainText?: true;
}>;

/**
 * The credentials a route that does its own authentication (no guard) can require; all listed ones are required
 * together. The names are those of the security schemes of the generated document, never credential values.
 */
export type HttpSecuritySchemeName =
    | 'customerAccessToken'
    | 'operatorAccessToken'
    | 'refreshCookie'
    | 'operatorRefreshCookie'
    | 'selectionTicketCookie'
    | 'selectionBindingCookie'
    | 'machineClientBasic';

/**
 * The runtime contract of one HTTP operation. Every schema here is the one the code validates or derives its types
 * from (ADR-052), so the generated OpenAPI document never relies on a second, hand-written schema model.
 */
export type HttpOperationContract = Readonly<{
    summary: string;
    /** Longer notes: flow, cookies that are not fixed-name, ordering of checks. */
    description?: string;
    /**
     * For a route without a guard: the credentials it checks itself. An empty list marks a public route (health,
     * sign-in entry points, whose callbacks are bound by `state` and a browser-binding cookie, never by a session).
     * Leave it out only for a route not yet qualified; the document then says `handled-in-controller`.
     */
    authentication?: readonly HttpSecuritySchemeName[];
    /** A state-changing browser route: the exact configured `Origin` and a JSON media type are checked first. */
    requiresAllowedOrigin?: true;
    /** One schema per `:param` of the route path; the keys must match the path exactly. */
    pathParameters?: Readonly<Record<string, ZodType>>;
    /** A strict object schema: each property is one query parameter. */
    query?: ZodType;
    /** Request body; JSON unless `bodyMediaType` says otherwise. */
    body?: ZodType;
    /** Only for the OAuth token endpoint, whose request body is a form (RFC 6749 §4.4.2), not JSON. */
    bodyMediaType?: 'application/x-www-form-urlencoded';
    responses: Readonly<Record<number, HttpResponseContract>>;
}>;

export const HTTP_OPERATION_CONTRACT_METADATA_KEY = 'iam:http-operation-contract';

/** Attaches the runtime contract of a route handler; routes without one are listed as metadata-only. */
export const ApiContract = (contract: HttpOperationContract): MethodDecorator =>
    SetMetadata(HTTP_OPERATION_CONTRACT_METADATA_KEY, contract);
