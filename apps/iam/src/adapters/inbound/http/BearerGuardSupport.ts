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

import { HttpException } from '@nestjs/common';
import type { HttpReply } from './HumanHttpSupport';

/** Where a guarded operation applies inside the caller's own customer; a request can never name another one. */
export type RouteTarget =
    | Readonly<{ kind: 'customer' }>
    /** The tenant id is read from this route parameter and resolved inside the caller's customer. */
    | Readonly<{ kind: 'tenant'; param: string }>;

export type ResolvedTarget = Readonly<{ kind: 'customer' }> | Readonly<{ kind: 'tenant'; tenantId: string }>;

const MAX_TENANT_ID_LENGTH = 64;

/** `undefined` when the declared tenant parameter is missing, empty, repeated or oversized. */
export const resolveRouteTarget = (target: RouteTarget, params: unknown): ResolvedTarget | undefined => {
    if (target.kind === 'customer') {
        return Object.freeze({ kind: 'customer' });
    }

    const value =
        params !== null && typeof params === 'object' ? (params as Record<string, unknown>)[target.param] : undefined;

    return typeof value === 'string' && value.length > 0 && value.length <= MAX_TENANT_ID_LENGTH
        ? Object.freeze({ kind: 'tenant', tenantId: value })
        : undefined;
};

/** Nest turns a `false` into its own 403, so every refusal is an exception carrying the exact status and body. */
export const refuse = (statusCode: number, body: Readonly<Record<string, unknown>>): never => {
    throw new HttpException(body, statusCode);
};

export const refuseUnauthenticated = (reply: HttpReply): never => {
    reply.header('WWW-Authenticate', 'Bearer');

    return refuse(401, { error: 'unauthenticated' });
};
