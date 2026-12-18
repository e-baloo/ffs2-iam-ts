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

/** The IAM token verification keys, published for the APIs that consume IAM access tokens (RFC 7517 JWK Set). */

export const PublishedSigningJwkSchema = z.strictObject({
  kty: z.literal("RSA"),
  use: z.literal("sig"),
  alg: z.literal("RS256"),
  kid: z.string().min(1).max(128),
  n: z.string().min(1),
  e: z.string().min(1),
});

export const JwksResponseSchema = z.strictObject({
  keys: z.array(PublishedSigningJwkSchema).min(1).max(16),
});

export const jwksContracts = {
  keys: {
    summary: "The public keys that verify IAM access tokens.",
    description:
      "Public and unauthenticated. The set holds the signing key and, during a rotation, the retiring keys that stay valid for at least the maximum token lifetime plus a margin. Select the key by the `kid` of the token and refetch once when it is unknown. Customer, operator and machine tokens share these keys; the audience tells the profiles apart.",
    authentication: [],
    responses: {
      200: {
        description: "The current verification keys.",
        schema: JwksResponseSchema,
        headers: {
          "Cache-Control": "`public, max-age=300`: a new key is seen within five minutes.",
        },
      },
      503: {
        description:
          "No verification keyring is configured; nothing about the configuration is revealed. Never cached.",
        plainText: true,
        headers: { "Cache-Control": "`no-store`." },
      },
    },
  },
} as const satisfies Record<string, HttpOperationContract>;
