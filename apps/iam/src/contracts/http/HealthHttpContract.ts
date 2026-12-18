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

export const HealthNotReadyResponseSchema = z.strictObject({
  status: z.literal("not-ready"),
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
      "Ready while the process can read its database and its role is working: the gRPC port is bound (grpc), the " +
      "schedulers have not failed three cycles in a row (worker). Otherwise 503 with no detail; the failing check " +
      "is journaled when the state changes. It does not probe the identity provider.",
    authentication: [],
    responses: {
      200: { description: "Ready.", schema: HealthReadyResponseSchema },
      503: {
        description: "Not ready: do not route traffic here. The body never says why.",
        schema: HealthNotReadyResponseSchema,
      },
    },
  },
} as const satisfies Record<string, HttpOperationContract>;
