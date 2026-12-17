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

import { z } from 'zod';
import { CustomerIdSchema } from '../../domain/identifiers';
import { PermissionIdSchema } from '../../domain/authorization/PermissionSelector';
import { SlugSchema } from '../../types/Slug';
import { UuidV7Schema } from '../../types/UuidV7';
import {
    errorResponse,
    jsonBodyResponses,
    noContentResponse,
    numberedPageSchema,
    NumberedPageQuerySchema,
    platformOperatorGuardResponses,
    unavailableResponse,
    UserIdSchema,
} from './CommonHttpContract';
import type { HttpOperationContract } from './HttpOperationContract';

/** Platform-operator administration: User status, operator bindings, customer administrators and permission catalogs. */

export const UserStatusBodySchema = z.strictObject({ status: z.enum(['active', 'suspended']) });

export const CatalogRevisionSchema = z.strictObject({
    catalog_version: z.number().int().min(1),
    manifest_sha256: z.string().regex(/^[0-9a-f]{64}$/),
});

/**
 * The manifest as an operator posts it. It documents the shape only: `parsePermissionCatalogManifest` stays the
 * authority (namespace rules, one resource per catalog, PermissionIds inside the namespace), and a test keeps the
 * two in agreement on representative manifests.
 */
export const PermissionCatalogManifestBodySchema = z.strictObject({
    catalogNamespace: SlugSchema.describe('The business BC namespace (a slug); `bc-iam` is reserved.'),
    catalogVersion: z.number().int().min(1).describe('Monotonic version; a lower or conflicting one is `409 revision-stale`.'),
    resourceIdentifier: z.string().min(1).describe('The exact resource (token audience) this catalog belongs to.'),
    permissionIds: z
        .array(PermissionIdSchema)
        .describe('Every PermissionId of the catalog, each inside its namespace, no duplicate.'),
});

export const ImportPermissionCatalogResponseSchema = z.strictObject({
    catalog_namespace: SlugSchema,
    revision: CatalogRevisionSchema,
    change: z.enum(['created', 'advanced', 'unchanged']),
    added_permission_ids: z.array(PermissionIdSchema),
    removed_permission_ids: z.array(PermissionIdSchema),
});

/** Exactly the revision the operator reviewed and the complete set of PermissionIds approved (empty allowed). */
export const CatalogApprovalBodySchema = z.strictObject({
    expected_revision: CatalogRevisionSchema,
    permission_ids: z.array(z.string()),
});

export const ApprovePermissionCatalogResponseSchema = z.strictObject({
    catalog_namespace: SlugSchema,
    customer_id: CustomerIdSchema,
    revision: CatalogRevisionSchema,
    permission_ids: z.array(PermissionIdSchema),
    change: z.enum(['created', 'replaced', 'unchanged']),
});

export const RevokePermissionCatalogApprovalResponseSchema = z.strictObject({
    catalog_namespace: SlugSchema,
    customer_id: CustomerIdSchema,
    revision: CatalogRevisionSchema,
    revoked_permission_ids: z.array(PermissionIdSchema),
});

export const ProvisionCustomerAdministratorResponseSchema = z.strictObject({
    role_id: UuidV7Schema,
    user_id: UserIdSchema,
    role_created: z.boolean(),
});

export const PlatformOperatorItemSchema = z.strictObject({
    user_id: UserIdSchema,
    binding_status: z.enum(['active', 'revoked']),
    user_status: z.enum(['active', 'suspended', 'deleted']),
    created_at_ms: z.number().int().min(0),
    revoked_at_ms: z.number().int().min(0).nullable(),
});

export type PlatformOperatorListItem = z.input<typeof PlatformOperatorItemSchema>;

const strict = platformOperatorGuardResponses(true);
const conflict = (codes: string) => errorResponse(`A refusal with its reason code: ${codes}.`);

export const operatorAdministrationContracts = {
    setUserStatus: {
        summary: 'Suspend or reactivate a User in every customer; the same status again is a no-op.',
        pathParameters: { userId: UserIdSchema },
        body: UserStatusBodySchema,
        responses: {
            ...strict,
            ...jsonBodyResponses,
            204: noContentResponse('Done (also when the User already had this status).'),
            404: errorResponse('Unknown User or malformed id.'),
            409: conflict('`last-platform-operator` or `user-unavailable`'),
            503: unavailableResponse,
        },
    },
    provisionCustomerAdministrator: {
        summary: 'Make an existing active member the administrator of a customer, creating the reserved admin role on first use.',
        pathParameters: { customerId: CustomerIdSchema, userId: UserIdSchema },
        responses: {
            ...strict,
            201: { description: 'Assigned.', schema: ProvisionCustomerAdministratorResponseSchema },
            404: errorResponse('A malformed customer or User id.'),
            409: conflict('`assignment-already-exists`, `principal-unavailable`, `scope-unavailable` or `role-conflict`'),
            503: unavailableResponse,
        },
    },
    listOperators: {
        summary: 'List every platform-operator binding, active and revoked, oldest first. No external identity is exposed.',
        query: NumberedPageQuerySchema,
        responses: {
            ...platformOperatorGuardResponses(false),
            200: { description: 'One numbered page.', schema: numberedPageSchema(PlatformOperatorItemSchema) },
            400: errorResponse('An unknown or invalid query parameter.'),
            503: unavailableResponse,
        },
    },
    grantOperatorBinding: {
        summary: 'Make a User a platform operator; idempotent.',
        pathParameters: { userId: UserIdSchema },
        responses: {
            ...strict,
            204: noContentResponse('Done (also when the User already is an operator).'),
            404: errorResponse('Unknown User or malformed id.'),
            409: conflict('`user-unavailable`'),
            503: unavailableResponse,
        },
    },
    revokeOperatorBinding: {
        summary: 'Remove the platform-operator binding of a User and end their operator sessions; idempotent.',
        pathParameters: { userId: UserIdSchema },
        responses: {
            ...strict,
            204: noContentResponse('Done (also for a User who is not an operator).'),
            404: errorResponse('Unknown User or malformed id.'),
            409: conflict('`last-platform-operator`'),
            503: unavailableResponse,
        },
    },
    importPermissionCatalog: {
        summary: 'Import one business-BC permission catalog revision (the whole manifest).',
        body: PermissionCatalogManifestBodySchema,
        responses: {
            ...strict,
            415: jsonBodyResponses[415],
            201: { description: 'A new catalog.', schema: ImportPermissionCatalogResponseSchema },
            200: { description: 'The revision advanced, or is unchanged.', schema: ImportPermissionCatalogResponseSchema },
            400: errorResponse('`invalid-manifest`.'),
            409: conflict(
                '`revision-stale` or `catalog-conflict` (a rebound resource, or a removed PermissionId a role still references)'
            ),
            503: unavailableResponse,
        },
    },
    approvePermissionCatalog: {
        summary: 'Replace one customer’s complete approval of a catalog. The approver must differ from the importer.',
        pathParameters: { customerId: CustomerIdSchema, catalogNamespace: SlugSchema },
        body: CatalogApprovalBodySchema,
        responses: {
            ...strict,
            ...jsonBodyResponses,
            201: { description: 'The approval was created.', schema: ApprovePermissionCatalogResponseSchema },
            200: { description: 'The approval was replaced, or is unchanged.', schema: ApprovePermissionCatalogResponseSchema },
            404: errorResponse('Unknown catalog, or a malformed path.'),
            409: conflict(
                '`revision-not-imported` or `invalid-command` (unknown customer, or PermissionIds outside the catalog)'
            ),
            503: unavailableResponse,
        },
    },
    revokePermissionCatalogApproval: {
        summary: 'Withdraw one catalog from one customer: its availability and every scope approval. Nothing is cascaded.',
        pathParameters: { customerId: CustomerIdSchema, catalogNamespace: SlugSchema },
        responses: {
            ...strict,
            200: { description: 'Withdrawn.', schema: RevokePermissionCatalogApprovalResponseSchema },
            404: errorResponse('Unknown catalog, a customer without approval, or a malformed path.'),
            409: conflict('`role-references-remain`'),
            503: unavailableResponse,
        },
    },
} as const satisfies Record<string, HttpOperationContract>;
