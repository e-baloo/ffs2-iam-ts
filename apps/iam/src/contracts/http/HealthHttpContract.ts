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

/** Liveness and readiness probes: public, constant, and they reveal nothing about dependencies. */

export const HealthLiveResponseSchema = z.strictObject({
  status: z.literal("ok"),
});
export const HealthReadyResponseSchema = z.strictObject({
  status: z.literal("ready"),
});

export const healthContracts = {
  live: {
    summary: "The process is up.",
    authentication: [],
    responses: {
      200: { description: "Alive.", schema: HealthLiveResponseSchema },
    },
  },
  ready: {
    summary: "The process accepts traffic.",
    description:
      "Currently constant: it does not probe the database or the provider.",
    authentication: [],
    responses: {
      200: { description: "Ready.", schema: HealthReadyResponseSchema },
    },
  },
} as const satisfies Record<string, HttpOperationContract>;
