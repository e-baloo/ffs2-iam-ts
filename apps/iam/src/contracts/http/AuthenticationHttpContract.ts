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
import { OPAQUE_VALUE_PATTERN, setCookieHeader } from "./CommonHttpContract";
import type {
  HttpOperationContract,
  HttpResponseContract,
} from "./HttpOperationContract";

/**
 * Browser sign-in entry points (human, operator and the initial-operator bootstrap): redirect flows that answer
 * plain text or a redirect, never JSON and never a credential in a URL or body. They are public routes: a callback
 * is bound by the single-use `state`, the matching browser-binding cookie and the provider's issuer parameter.
 */

/** The authorization response the provider redirects the browser to; exactly one of `code` and `error`. */
export const OidcCallbackQuerySchema = z.object({
  state: z
    .string()
    .regex(OPAQUE_VALUE_PATTERN)
    .describe("The single-use state issued at the start of the flow."),
  iss: z
    .string()
    .min(1)
    .describe(
      "The authorization response issuer (RFC 9207); it must be the expected provider.",
    ),
  code: z
    .string()
    .min(1)
    .optional()
    .describe(
      "The authorization code; exactly one of `code` and `error` is required.",
    ),
  error: z
    .string()
    .min(1)
    .optional()
    .describe("The provider error code; its value is never reflected."),
});

const text = (
  description: string,
  headers?: Readonly<Record<string, string>>,
): HttpResponseContract => ({
  description,
  plainText: true,
  ...(headers === undefined ? {} : { headers }),
});

const redirect = (
  description: string,
  headers: Readonly<Record<string, string>>,
): HttpResponseContract => ({
  description,
  headers,
});

const unavailable = text(
  "Authentication is unavailable (not configured, or a dependency failed); no provider output is reflected.",
);
const callbackFailure = text(
  "Authentication could not be completed; one generic answer for every cause (bad state, binding, issuer, code, provider error, refused identity). The single-use binding cookie is cleared.",
  setCookieHeader("Expires the login binding cookie."),
);
const callbackUnavailable = text(
  "Authentication is unavailable (not configured, or a dependency failed); no provider output is reflected. When the provider itself could not be reached (code exchange or signing keys) the answer carries `Retry-After` and the spent binding cookie is cleared: the code is single use, so the sign-in must be restarted.",
  {
    "Retry-After":
      "Seconds to wait before restarting the sign-in; present only when the provider was unavailable.",
    ...setCookieHeader("Expires the login binding cookie when it was valid."),
  },
);
const BINDING_COOKIE_NOTE =
  "The browser binding is the cookie `__Host-iam_login_<state>` (Lax, HttpOnly, Secure, Path=/, five minutes), named after the `state` it belongs to; it is single use and always cleared.";

const start = (summary: string, description: string) =>
  ({
    summary,
    description: `${description} ${BINDING_COOKIE_NOTE}`,
    authentication: [],
    responses: {
      302: redirect(
        "Redirect to the provider authorization endpoint (PKCE, `state`, `nonce`).",
        {
          Location: "The provider authorization URL.",
          ...setCookieHeader("Sets the login binding cookie."),
        },
      ),
      503: unavailable,
    },
  }) as const satisfies HttpOperationContract;

export const authenticationContracts = {
  humanLoginStart: start(
    "Start the ordinary human sign-in with the provider.",
    "Customer users sign in with a passkey; the session is created by the callback.",
  ),
  humanLoginCallback: {
    summary: "Complete the ordinary human sign-in.",
    description: `Sets the Strict refresh cookie and redirects to the signed-in path, or sets the customer-selection cookies and redirects to the selection path when several customers are eligible. The access token is never returned here: the SPA obtains it through \`POST /auth/refresh\`. ${BINDING_COOKIE_NOTE}`,
    authentication: [],
    query: OidcCallbackQuerySchema,
    responses: {
      302: redirect("Signed in, or a customer must be selected.", {
        Location: "The configured SPA path (signed-in or customer selection).",
        ...setCookieHeader(
          "Clears the binding cookie and sets the refresh cookie, or the selection ticket and binding cookies.",
        ),
      }),
      400: callbackFailure,
      503: callbackUnavailable,
    },
  },
  operatorLoginStart: start(
    "Start the platform-operator sign-in on the operator provider connection.",
    "The operator connection is distinct from the customer one.",
  ),
  operatorLoginCallback: {
    summary: "Complete the platform-operator sign-in.",
    description: `Sets the Strict operator refresh cookie and redirects to the operator console. A caller who authenticates but holds no active operator binding gets the same generic 400 as any other failure, so the route reveals nothing about who is an operator. ${BINDING_COOKIE_NOTE}`,
    authentication: [],
    query: OidcCallbackQuerySchema,
    responses: {
      302: redirect("Signed in as operator.", {
        Location: "The configured operator console path.",
        ...setCookieHeader(
          "Clears the binding cookie and sets the operator refresh cookie.",
        ),
      }),
      400: callbackFailure,
      503: callbackUnavailable,
    },
  },
  bootstrapStart: start(
    "Start the initial IAM operator bootstrap sign-in.",
    "Bootstrap only: it binds the very first platform operator and is not the ordinary sign-in. The binding cookie is `__Host-iam_oidc_<state>` (Lax, HttpOnly, Secure, five minutes).",
  ),
  bootstrapCallback: {
    summary: "Complete the initial IAM operator bootstrap.",
    description:
      "One-time bootstrap of the first platform operator: it needs fresh verified passkey evidence, cannot replay after completion or once an operator is bound, creates no session and returns no credential.",
    authentication: [],
    query: OidcCallbackQuerySchema,
    responses: {
      200: text(
        "The bootstrap completed.",
        setCookieHeader("Expires the bootstrap binding cookie."),
      ),
      400: callbackFailure,
      503: unavailable,
    },
  },
} as const satisfies Record<string, HttpOperationContract>;
