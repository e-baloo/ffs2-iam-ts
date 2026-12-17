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
import { TenantIdSchema } from "../../domain/identifiers";
import { MAX_MEMBERSHIP_DISPLAY_LABEL_LENGTH } from "../../domain/memberships/MembershipDisplayLabel";
import {
  MAX_MEMBERSHIP_SEARCH_LENGTH,
  MIN_MEMBERSHIP_SEARCH_LENGTH,
} from "../../domain/memberships/MembershipLabelSearch";
import {
  customerOperationGuardResponses,
  errorResponse,
  jsonBodyResponses,
  noContentResponse,
  NumberedPageQuerySchema,
  numberedPageSchema,
  RoleIdPathSchema,
  unavailableResponse,
  UserIdSchema,
} from "./CommonHttpContract";
import type { HttpOperationContract } from "./HttpOperationContract";
import {
  CustomerRoleDetailSchema,
  CustomerRoleItemSchema,
  RoleAssignmentItemSchema,
  RolePermissionItemSchema,
} from "./OperatorReadHttpContract";
import { UserStatusBodySchema } from "./OperatorAdministrationHttpContract";

/**
 * Customer-administrator routes behind the Bearer guard (`CustomerOperationGuard`): the customer always comes from
 * the access token, never from the request, and a resource of another customer is indistinguishable from a missing one.
 */

/**
 * A member's own-customer display label; `null` clears it. The length bounds are in Unicode code points after NFC
 * and are enforced by `parseMembershipDisplayLabel` (which also rejects padded or controlled text); they are only
 * documented here, because Zod counts UTF-16 units and would change what the parser accepts.
 */
export const MembershipLabelBodySchema = z.strictObject({
  label: z
    .string()
    .meta({ minLength: 1, maxLength: MAX_MEMBERSHIP_DISPLAY_LABEL_LENGTH })
    .nullable(),
});

/** Same body as the operator User status route: exactly `{status}`. */
export const MembershipStatusBodySchema = UserStatusBodySchema;

export const CustomerMembershipItemSchema = z.strictObject({
  user_id: UserIdSchema,
  label: z
    .string()
    .nullable()
    .describe(
      "This customer’s own display label for the member, or null when none was set.",
    ),
  status: z.enum(["active", "suspended"]),
  created_at_ms: z.number().int().min(0),
});

export const TenantMembershipItemSchema = z.strictObject({
  user_id: UserIdSchema,
  label: z.string().nullable(),
  created_at_ms: z.number().int().min(0),
});

export type CustomerMembershipListItem = z.input<
  typeof CustomerMembershipItemSchema
>;
export type TenantMembershipListItem = z.input<
  typeof TenantMembershipItemSchema
>;

export const MembershipListQuerySchema = NumberedPageQuerySchema.extend({
  q: z
    .string()
    .min(MIN_MEMBERSHIP_SEARCH_LENGTH)
    .max(MAX_MEMBERSHIP_SEARCH_LENGTH)
    .optional()
    .describe(
      `Plain-text label search, ${MIN_MEMBERSHIP_SEARCH_LENGTH} to ${MAX_MEMBERSHIP_SEARCH_LENGTH} characters, matched case- and accent-insensitively. An invalid term is rejected with 400, never repaired.`,
    ),
});

const read = customerOperationGuardResponses(false);
const strict = customerOperationGuardResponses(true);
const badQuery = errorResponse(
  "An unknown or invalid query parameter (`invalid-request`).",
);
const notFound = (what: string) =>
  errorResponse(
    `${what}; one and the same answer, so ids cannot be probed (\`not-found\`).`,
  );
const page = (description: string, item: z.ZodType) => ({
  description,
  schema: numberedPageSchema(item),
});

const roleId = { roleId: RoleIdPathSchema } as const;
const roleNotFound = notFound(
  "The role is missing, malformed, owned by another customer, or the platform’s",
);

export const adminRoleContracts = {
  listRoles: {
    summary: "List the customer-scoped roles of the caller’s customer.",
    query: NumberedPageQuerySchema,
    responses: {
      ...read,
      200: page("One numbered page.", CustomerRoleItemSchema),
      400: badQuery,
      503: unavailableResponse,
    },
  },
  getRole: {
    summary:
      "Read one role of the caller’s customer with its owner scope and rule counts.",
    pathParameters: roleId,
    responses: {
      ...read,
      200: { description: "The role.", schema: CustomerRoleDetailSchema },
      404: roleNotFound,
      503: unavailableResponse,
    },
  },
  listRolePermissions: {
    summary:
      "List the exact allow and deny rules of a role, ordered by PermissionId.",
    pathParameters: roleId,
    query: NumberedPageQuerySchema,
    responses: {
      ...read,
      200: page("One numbered page.", RolePermissionItemSchema),
      400: badQuery,
      404: roleNotFound,
      503: unavailableResponse,
    },
  },
  listRoleAssignments: {
    summary: "List the Users and machine principals holding a role.",
    pathParameters: roleId,
    query: NumberedPageQuerySchema,
    responses: {
      ...read,
      200: page("One numbered page.", RoleAssignmentItemSchema),
      400: badQuery,
      404: roleNotFound,
      503: unavailableResponse,
    },
  },
  removeUserAssignment: {
    summary: "Remove one User from a role of the caller’s customer.",
    description:
      "Requires phishing-resistant proof younger than five minutes. Removing the customer’s last active administrator is refused.",
    pathParameters: { ...roleId, userId: UserIdSchema },
    responses: {
      ...strict,
      204: noContentResponse("Done."),
      404: notFound(
        "The role or the assignment is missing, malformed or owned by another customer",
      ),
      409: errorResponse(
        "`last-administrator`: the customer would be left without an active administrator.",
      ),
      503: unavailableResponse,
    },
  },
  assignUser: {
    summary:
      "Give one User of the caller’s customer a role of that customer; idempotent.",
    description:
      "Requires phishing-resistant proof younger than five minutes. The request has no body: nothing but the path decides.",
    pathParameters: { ...roleId, userId: UserIdSchema },
    responses: {
      ...strict,
      204: noContentResponse(
        "Done (also when the User already held the role).",
      ),
      404: notFound(
        "The role or the User is missing, malformed, foreign, or the User is not a member of the customer",
      ),
      409: errorResponse(
        "A reason code: `principal-unavailable` (suspended User) or `scope-unavailable` (suspended membership, inactive customer or tenant, or no tenant membership for a tenant role).",
      ),
      503: unavailableResponse,
    },
  },
} as const satisfies Record<string, HttpOperationContract>;

export const adminMembershipContracts = {
  listCustomerMemberships: {
    summary:
      "List the members of the caller’s customer, with an optional label search.",
    query: MembershipListQuerySchema,
    responses: {
      ...read,
      200: page("One numbered page.", CustomerMembershipItemSchema),
      400: badQuery,
      503: unavailableResponse,
    },
  },
  listTenantMemberships: {
    summary:
      "List the members of one tenant of the caller’s customer, with an optional label search.",
    pathParameters: { tenantId: TenantIdSchema },
    query: MembershipListQuerySchema,
    responses: {
      ...read,
      200: page("One numbered page.", TenantMembershipItemSchema),
      400: badQuery,
      404: notFound(
        "The tenant is missing, malformed or belongs to another customer",
      ),
      503: unavailableResponse,
    },
  },
  setMembershipLabel: {
    summary:
      "Replace, or with `null` clear, the display label this customer gives one of its members.",
    pathParameters: { userId: UserIdSchema },
    body: MembershipLabelBodySchema,
    responses: {
      ...read,
      ...jsonBodyResponses,
      204: noContentResponse("Done (also when the label is unchanged)."),
      404: notFound(
        "The User is unknown, malformed or not a member of the caller’s customer",
      ),
      503: unavailableResponse,
    },
  },
  setMembershipStatus: {
    summary: "Suspend or reactivate a member of the caller’s customer.",
    description:
      "Suspending an administrator is an effective administrator removal, so both directions require proof younger than five minutes. Suspension revokes that User’s sessions in this customer.",
    pathParameters: { userId: UserIdSchema },
    body: MembershipStatusBodySchema,
    responses: {
      ...strict,
      ...jsonBodyResponses,
      204: noContentResponse(
        "Done (also when the member already had this status).",
      ),
      404: notFound(
        "The User is unknown, malformed or not a member of the caller’s customer",
      ),
      409: errorResponse(
        "`last-administrator`: suspending would leave the customer without an active administrator.",
      ),
      503: unavailableResponse,
    },
  },
} as const satisfies Record<string, HttpOperationContract>;
