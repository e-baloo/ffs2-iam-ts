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
    NumberedPageQuerySchema,
    numberedPageSchema,
    platformOperatorGuardResponses,
    unavailableResponse,
} from './CommonHttpContract';
import { CatalogRevisionSchema } from './OperatorAdministrationHttpContract';
import type { HttpOperationContract } from './HttpOperationContract';

/** Platform-operator and customer-administrator reads of catalogs, approvals and roles (ADR-074, ADR-029 pages). */

/** One imported catalog without its PermissionIds, which are a separate bounded page. */
export const PermissionCatalogItemSchema = z.strictObject({
    catalog_namespace: SlugSchema,
    resource_identifier: z.string().min(1),
    revision: CatalogRevisionSchema,
    permission_count: z.number().int().min(0),
    imported_at_ms: z.number().int().min(0),
    imported_by_operator_user_id: z.string().nullable(),
});

/** One customer's approval of a catalog; the scope PermissionIds are a separate bounded page. */
export const CustomerCatalogApprovalItemSchema = z.strictObject({
    catalog_namespace: SlugSchema,
    customer_id: CustomerIdSchema,
    current_revision: CatalogRevisionSchema.describe('The catalog revision as it is now.'),
    approved_permission_count: z.number().int().min(0),
    approved_at_ms: z.number().int().min(0),
    approved_by_operator_user_id: z.string().nullable(),
});

export const PermissionIdItemSchema = z.strictObject({ permission_id: PermissionIdSchema });

export const CustomerRoleItemSchema = z.strictObject({
    id: UuidV7Schema,
    name: z.string(),
    allow_count: z.number().int().min(0),
    deny_count: z.number().int().min(0),
});

export const CustomerRoleDetailSchema = z.strictObject({
    id: UuidV7Schema,
    name: z.string(),
    scope: z.union([
        z.strictObject({ kind: z.literal('customer') }),
        z.strictObject({ kind: z.literal('tenant'), tenant_id: z.string().min(1) }),
    ]),
    allow_count: z.number().int().min(0),
    deny_count: z.number().int().min(0),
    created_at_ms: z.number().int().min(0),
    updated_at_ms: z.number().int().min(0),
});

export const RolePermissionItemSchema = z.strictObject({ permission_id: PermissionIdSchema, effect: z.enum(['allow', 'deny']) });

export const RoleAssignmentItemSchema = z.strictObject({
    principal_kind: z.enum(['user', 'machine-principal']),
    principal_id: z.string().min(1),
    label: z
        .string()
        .nullable()
        .describe('The owning customer’s display label for a User holder; always null for a machine principal.'),
    created_at_ms: z.number().int().min(0),
});

export type PermissionCatalogListItem = z.input<typeof PermissionCatalogItemSchema>;
export type CustomerCatalogApprovalItem = z.input<typeof CustomerCatalogApprovalItemSchema>;
export type PermissionIdListItem = z.input<typeof PermissionIdItemSchema>;
export type CustomerRoleListItem = z.input<typeof CustomerRoleItemSchema>;
export type CustomerRoleDetail = z.input<typeof CustomerRoleDetailSchema>;
export type RolePermissionListItem = z.input<typeof RolePermissionItemSchema>;
export type RoleAssignmentListItem = z.input<typeof RoleAssignmentItemSchema>;

const read = platformOperatorGuardResponses(false);
const notFound = (what: string) => errorResponse(`${what}, or a malformed path.`);
const page = (description: string, item: z.ZodType) => ({ description, schema: numberedPageSchema(item) });
const badQuery = errorResponse('An unknown or invalid query parameter.');
const one = (description: string, schema: z.ZodType) => ({ description, schema });

export const operatorReadContracts = {
    listCatalogs: {
        summary: 'List the imported permission catalogs by namespace, without their PermissionIds.',
        query: NumberedPageQuerySchema,
        responses: {
            ...read,
            200: page('One numbered page.', PermissionCatalogItemSchema),
            400: badQuery,
            503: unavailableResponse,
        },
    },
    getCatalog: {
        summary: 'Read one imported catalog.',
        pathParameters: { catalogNamespace: SlugSchema },
        responses: {
            ...read,
            200: one('The catalog.', PermissionCatalogItemSchema),
            404: notFound('Unknown catalog'),
            503: unavailableResponse,
        },
    },
    listCatalogPermissions: {
        summary: 'List the PermissionIds of one imported catalog, ordered.',
        pathParameters: { catalogNamespace: SlugSchema },
        query: NumberedPageQuerySchema,
        responses: {
            ...read,
            200: page('One numbered page.', PermissionIdItemSchema),
            400: badQuery,
            404: notFound('Unknown catalog'),
            503: unavailableResponse,
        },
    },
    listCustomerApprovals: {
        summary: 'List the catalogs approved for a customer, with each catalog’s current revision. An unknown customer has none.',
        pathParameters: { customerId: CustomerIdSchema },
        query: NumberedPageQuerySchema,
        responses: {
            ...read,
            200: page('One numbered page.', CustomerCatalogApprovalItemSchema),
            400: badQuery,
            404: errorResponse('A malformed customer id.'),
            503: unavailableResponse,
        },
    },
    getCustomerApproval: {
        summary: 'Read one customer’s approval of one catalog.',
        pathParameters: { customerId: CustomerIdSchema, catalogNamespace: SlugSchema },
        responses: {
            ...read,
            200: one('The approval.', CustomerCatalogApprovalItemSchema),
            404: notFound('No such approval'),
            503: unavailableResponse,
        },
    },
    listCustomerApprovalPermissions: {
        summary: 'List the scope PermissionIds a customer approved for one catalog, ordered.',
        pathParameters: { customerId: CustomerIdSchema, catalogNamespace: SlugSchema },
        query: NumberedPageQuerySchema,
        responses: {
            ...read,
            200: page('One numbered page.', PermissionIdItemSchema),
            400: badQuery,
            404: notFound('No such approval'),
            503: unavailableResponse,
        },
    },
    listRoles: {
        summary: 'List the customer-scoped roles of a customer (tenant-owned roles are read by id).',
        pathParameters: { customerId: CustomerIdSchema },
        query: NumberedPageQuerySchema,
        responses: {
            ...read,
            200: page('One numbered page.', CustomerRoleItemSchema),
            400: badQuery,
            404: errorResponse('A malformed customer id.'),
            503: unavailableResponse,
        },
    },
    getRole: {
        summary: 'Read one role of a customer, without its rules.',
        pathParameters: { customerId: CustomerIdSchema, roleId: UuidV7Schema },
        responses: {
            ...read,
            200: one('The role.', CustomerRoleDetailSchema),
            404: notFound('No such role for this customer'),
            503: unavailableResponse,
        },
    },
    listRolePermissions: {
        summary: 'List the exact allow and Deny rules of a role, ordered by PermissionId.',
        pathParameters: { customerId: CustomerIdSchema, roleId: UuidV7Schema },
        query: NumberedPageQuerySchema,
        responses: {
            ...read,
            200: page('One numbered page.', RolePermissionItemSchema),
            400: badQuery,
            404: notFound('No such role for this customer'),
            503: unavailableResponse,
        },
    },
    listRoleAssignments: {
        summary: 'List who holds a role, Users and machine principals.',
        pathParameters: { customerId: CustomerIdSchema, roleId: UuidV7Schema },
        query: NumberedPageQuerySchema,
        responses: {
            ...read,
            200: page('One numbered page.', RoleAssignmentItemSchema),
            400: badQuery,
            404: notFound('No such role for this customer'),
            503: unavailableResponse,
        },
    },
} as const satisfies Record<string, HttpOperationContract>;
