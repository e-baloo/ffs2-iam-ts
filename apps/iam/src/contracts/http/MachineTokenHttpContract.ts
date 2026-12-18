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

import { z } from "zod";
import type { HttpOperationContract } from "./HttpOperationContract";

/**
 * The machine token endpoint (ADR-091). Its wire names are fixed by RFC 6749 (`grant_type`, `access_token`,
 * `token_type`, `expires_in`, `error`) and RFC 8707 (`resource`), not by the camelCase rule of ADR-085.
 */

/** Maximum size of the form body; the request is refused as `invalid_request` beyond it. */
export const MACHINE_TOKEN_MAX_BODY_BYTES = 4096;

export const MachineTokenRequestSchema = z.strictObject({
  grant_type: z.literal("client_credentials"),
  resource: z
    .string()
    .min(1)
    .max(2048)
    .describe("The exact identifier of the one receiving API (RFC 8707)."),
  scope: z
    .string()
    .min(1)
    .max(2048)
    .describe("Space-separated exact permission identifiers requested as a ceiling."),
});

export const MachineTokenResponseSchema = z.strictObject({
  access_token: z.string().min(1),
  token_type: z.literal("Bearer"),
  expires_in: z.literal(300),
});

export const MachineTokenErrorSchema = z.strictObject({
  error: z.enum([
    "invalid_request",
    "invalid_client",
    "invalid_scope",
    "invalid_target",
    "unsupported_grant_type",
    "temporarily_unavailable",
  ]),
});

const NO_CACHE_HEADERS = {
  "Cache-Control": "`no-store`.",
  Pragma: "`no-cache`.",
} as const;

export const machineTokenContracts = {
  issue: {
    summary: "Exchange machine client credentials for a short-lived IAM access token.",
    description:
      "OAuth 2.0 `client_credentials` (RFC 6749 §4.4) with one exact `resource` (RFC 8707). The client authenticates with HTTP Basic; credentials in the body are refused. The token is signed by IAM, lasts five minutes, is bound to the one `resource` and carries the requested PermissionIds as a ceiling only: IAM RBAC stays the final decision. No refresh token is issued. Every answer is `Cache-Control: no-store`. Failures carry only an `error` code. A request whose media type is not a form is refused by the HTTP layer before this route runs. Rate limiting by client or address is enforced by the reverse proxy, not by IAM.",
    authentication: ["machineClientBasic"],
    body: MachineTokenRequestSchema,
    bodyMediaType: "application/x-www-form-urlencoded",
    responses: {
      200: {
        description: "The access token.",
        schema: MachineTokenResponseSchema,
        headers: NO_CACHE_HEADERS,
      },
      400: {
        description:
          "`invalid_request` (malformed, duplicated, unknown or oversized form parameters), `unsupported_grant_type`, `invalid_scope` (not approved for the customer or malformed) or `invalid_target` (the resource is unknown, not approved for the customer or malformed).",
        schema: MachineTokenErrorSchema,
        headers: NO_CACHE_HEADERS,
      },
      401: {
        description:
          "`invalid_client`: missing, malformed or unknown credentials, or a client with no active IAM binding.",
        schema: MachineTokenErrorSchema,
        headers: {
          ...NO_CACHE_HEADERS,
          "WWW-Authenticate": "`Basic realm=\"iam-token\", charset=\"UTF-8\"`.",
        },
      },
      503: {
        description:
          "`temporarily_unavailable`: the endpoint is not configured, the identity provider is down or slow, or signing or the scope policy failed.",
        schema: MachineTokenErrorSchema,
        headers: { ...NO_CACHE_HEADERS, "Retry-After": "Seconds before retrying." },
      },
    },
  },
} as const satisfies Record<string, HttpOperationContract>;
