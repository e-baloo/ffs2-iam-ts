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
import { CustomerIdSchema } from "../../domain/identifiers";
import {
  EmptyObjectBodySchema,
  errorResponse,
  NumberedPageQuerySchema,
  numberedPageSchema,
  SessionTokensSchema,
  setCookieHeader,
  unauthenticatedResponse,
  unavailableResponse,
  unsafeMutationResponses,
} from "./CommonHttpContract";
import type { HttpOperationContract } from "./HttpOperationContract";

/**
 * Session lifecycle of the browser SPAs (customer and platform operator) and the pending customer selection. These
 * are mutations authenticated by a Strict cookie or a Bearer token and gated by the exact configured `Origin` plus a
 * JSON media type before any credential is read. A refresh credential only ever travels in its cookie, and a new
 * access token only in a response body.
 */

/** Exactly `{ customerId }`; the customer a signed-in session switches to (1 to 64 characters). */
export const SwitchCustomerBodySchema = z.strictObject({
  customerId: z.string().min(1).max(64),
});

/** `{}` lets IAM confirm the only eligible customer; `{ customerId }` names one among several. */
export const ConfirmCustomerSelectionBodySchema = z.strictObject({
  customerId: z.string().min(1).optional(),
});

export const SwitchCustomerResponseSchema = z.union([
  SessionTokensSchema,
  z.strictObject({ status: z.literal("unchanged") }),
]);

/** A customer the pending sign-in may select; status and internal membership data are never exposed. */
export const CustomerSelectionOptionSchema = z.strictObject({
  id: CustomerIdSchema,
  label: z.string(),
});
export const CustomerSelectionPageSchema = numberedPageSchema(
  CustomerSelectionOptionSchema,
);

export const ConfirmCustomerSelectionResponseSchema = z.union([
  SessionTokensSchema,
  z.strictObject({
    status: z.literal("selection-required"),
    options: CustomerSelectionPageSchema,
  }),
]);

export type CustomerSelectionOptionItem = z.input<
  typeof CustomerSelectionOptionSchema
>;

const origin = unsafeMutationResponses;
const sessionTokens = (description: string, cookie: string) => ({
  description,
  schema: SessionTokensSchema,
  headers: setCookieHeader(cookie),
});
const refreshUnavailable = errorResponse(
  "The refresh credential is absent, malformed, unknown, expired, replayed or the store failed (`refresh-unavailable`); one answer, and the cookie is left alone.",
);
const selectionUnavailable = errorResponse(
  "The selection ticket or its browser binding is absent or no longer usable (`selection-unavailable`).",
  setCookieHeader("Expires the selection cookies when the context is gone."),
);
const invalidBody = errorResponse(
  "The body is not exactly the documented shape (`invalid-request`).",
);

export const customerSessionContracts = {
  refresh: {
    summary:
      "Rotate the refresh credential and issue a new customer access token.",
    description:
      "Authenticated by the Strict refresh cookie; the body is exactly `{}`. A replayed credential revokes its whole family. An ordinary successful rotation is not audited (docs/16 §3).",
    authentication: ["refreshCookie"],
    requiresAllowedOrigin: true,
    body: EmptyObjectBodySchema,
    responses: {
      ...origin,
      200: sessionTokens(
        "A new access token; the new refresh credential replaces the cookie.",
        "Sets the rotated refresh cookie.",
      ),
      400: invalidBody,
      401: refreshUnavailable,
    },
  },
  logout: {
    summary: "Log out the current customer session.",
    description:
      "Revokes the session and its refresh family and audits it. The browser forgets its refresh cookie whatever the server could confirm. The body is exactly `{}`.",
    authentication: ["customerAccessToken"],
    requiresAllowedOrigin: true,
    body: EmptyObjectBodySchema,
    responses: {
      ...origin,
      204: {
        description: "Logged out.",
        headers: setCookieHeader("Expires the refresh cookie."),
      },
      400: invalidBody,
      401: {
        ...unauthenticatedResponse,
        headers: {
          ...unauthenticatedResponse.headers,
          ...setCookieHeader(
            "Expires the refresh cookie when a token was presented.",
          ),
        },
      },
    },
  },
  switchCustomer: {
    summary: "Switch the session to another customer the User belongs to.",
    description:
      "Needs a fresh passkey proof, an active membership and the OIDC connection bound to the session. A real switch bumps the epoch, revokes every earlier session and refresh family, and issues new tokens; switching to the active customer is a no-op.",
    authentication: ["customerAccessToken"],
    requiresAllowedOrigin: true,
    body: SwitchCustomerBodySchema,
    responses: {
      ...origin,
      200: {
        description:
          'New tokens (the refresh cookie is replaced), or `{ "status": "unchanged" }` when the customer is already active.',
        schema: SwitchCustomerResponseSchema,
        headers: setCookieHeader(
          "Sets the new refresh cookie (not set when unchanged).",
        ),
      },
      400: invalidBody,
      401: unauthenticatedResponse,
      403: errorResponse(
        "The `Origin` is not the configured one (`origin-not-allowed`), or the switch is refused (`switch-denied`).",
      ),
    },
  },
} as const satisfies Record<string, HttpOperationContract>;

export const customerSelectionContracts = {
  listOptions: {
    summary: "List the customers the pending sign-in may select.",
    description:
      "Authenticated by the selection ticket and its independent browser binding, both Strict cookies.",
    authentication: ["selectionTicketCookie", "selectionBindingCookie"],
    query: NumberedPageQuerySchema,
    responses: {
      200: {
        description: "One numbered page of eligible customers.",
        schema: CustomerSelectionPageSchema,
      },
      400: errorResponse(
        "An unknown or invalid query parameter (`invalid-request`).",
      ),
      401: selectionUnavailable,
      503: unavailableResponse,
    },
  },
  confirm: {
    summary:
      "Confirm the customer of the pending sign-in and create the session.",
    description:
      "With `{}` the only eligible customer is chosen; when several are eligible and none is named the answer is the first page of options. The final transaction revalidates eligibility.",
    authentication: ["selectionTicketCookie", "selectionBindingCookie"],
    requiresAllowedOrigin: true,
    body: ConfirmCustomerSelectionBodySchema,
    responses: {
      ...origin,
      200: {
        description:
          "The session is created (refresh cookie set, selection cookies cleared), or a selection is still required.",
        schema: ConfirmCustomerSelectionResponseSchema,
        headers: setCookieHeader(
          "Sets the refresh cookie and expires the selection cookies when the session is created.",
        ),
      },
      400: invalidBody,
      401: selectionUnavailable,
      403: errorResponse(
        "The `Origin` is not the configured one (`origin-not-allowed`), or the choice is refused (`selection-denied`).",
      ),
    },
  },
  cancel: {
    summary: "Abandon the pending sign-in.",
    description: "The body is exactly `{}`. The selection cookies are expired.",
    authentication: ["selectionTicketCookie", "selectionBindingCookie"],
    requiresAllowedOrigin: true,
    body: EmptyObjectBodySchema,
    responses: {
      ...origin,
      204: {
        description: "Cancelled.",
        headers: setCookieHeader("Expires the selection cookies."),
      },
      400: invalidBody,
      401: selectionUnavailable,
    },
  },
} as const satisfies Record<string, HttpOperationContract>;

export const operatorSessionContracts = {
  refresh: {
    summary:
      "Rotate the operator refresh credential and issue a new operator access token.",
    description:
      "Authenticated by the Strict operator refresh cookie; the body is exactly `{}`.",
    authentication: ["operatorRefreshCookie"],
    requiresAllowedOrigin: true,
    body: EmptyObjectBodySchema,
    responses: {
      ...origin,
      200: sessionTokens(
        "A new operator access token; the new refresh credential replaces the cookie.",
        "Sets the rotated operator refresh cookie.",
      ),
      400: invalidBody,
      401: refreshUnavailable,
    },
  },
  logout: {
    summary: "Log out the current platform-operator session.",
    description:
      "Revokes the operator session and its refresh family. The browser forgets its operator refresh cookie. The body is exactly `{}`.",
    authentication: ["operatorAccessToken"],
    requiresAllowedOrigin: true,
    body: EmptyObjectBodySchema,
    responses: {
      ...origin,
      204: {
        description: "Logged out.",
        headers: setCookieHeader("Expires the operator refresh cookie."),
      },
      400: invalidBody,
      401: {
        ...unauthenticatedResponse,
        headers: {
          ...unauthenticatedResponse.headers,
          ...setCookieHeader(
            "Expires the operator refresh cookie when a token was presented.",
          ),
        },
      },
    },
  },
} as const satisfies Record<string, HttpOperationContract>;
