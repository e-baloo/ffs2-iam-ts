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

/**
 * The roles one IAM process can play (ADR-101). Every role except `all` is a separate process with its own entry
 * point; they share one database and one configuration but never one memory, so nothing may rely on a role
 * seeing another's in-process state.
 *
 * - `api`: the HTTP surface (login, administration, operator, machine token, JWKS, OpenAPI, health).
 * - `grpc`: the inter-BC authorization transport over mutual TLS, plus health.
 * - `worker`: the background work (retention cleanups, provider status synchronisation, the fake Organization
 *   projection bootstrap), plus health.
 * - `all`: every role in one process, used by `main.js`, local development and the composition tests.
 */
export const IAM_PROCESS_ROLES = Object.freeze(['api', 'grpc', 'worker', 'all'] as const);

export type IamProcessRole = (typeof IAM_PROCESS_ROLES)[number];

/** Whether the role serves the business HTTP routes (everything but health is HTTP only in these roles). */
export const roleServesHttp = (role: IamProcessRole): boolean => role === 'api' || role === 'all';

/** Whether the role binds the inter-BC gRPC port. */
export const roleServesGrpc = (role: IamProcessRole): boolean => role === 'grpc' || role === 'all';

/** Whether the role runs the background schedulers and the startup projection bootstrap. */
export const roleRunsBackgroundWork = (role: IamProcessRole): boolean => role === 'worker' || role === 'all';

/** Only `all` migrates on its own; the separate roles require a schema that the `migrate` entry point applied. */
export const roleMigratesSchema = (role: IamProcessRole): boolean => role === 'all';

/** The default health listener port per role, so that the roles can run side by side on one host. */
export const DEFAULT_PORTS: Readonly<Record<IamProcessRole, number>> = Object.freeze({
    api: 3000,
    all: 3000,
    grpc: 3001,
    worker: 3002,
});
