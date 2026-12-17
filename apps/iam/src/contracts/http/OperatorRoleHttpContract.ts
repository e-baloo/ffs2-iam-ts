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
import { CustomerIdSchema, ServicePrincipalIdSchema, TenantIdSchema } from '../../domain/identifiers';
import { PermissionIdSchema } from '../../domain/authorization/PermissionSelector';
import { UuidV7Schema } from '../../types/UuidV7';
import {
    errorResponse,
    jsonBodyResponses,
    noContentResponse,
    platformOperatorGuardResponses,
    unavailableResponse,
    UserIdSchema,
} from './CommonHttpContract';
import type { HttpOperationContract } from './HttpOperationContract';

/** Platform-operator role management (ADR-073): roles, their exact allow and Deny rules, and their holders. */

/** Display label only; the use case rejects reserved, padded or empty names. */
export const CreateRoleBodySchema = z.strictObject({ name: z.string() });

export const CreateRoleResponseSchema = z.strictObject({ role_id: UuidV7Schema });

const strict = platformOperatorGuardResponses(true);
const refusal = (codes: string) => errorResponse(`A refusal with its reason code: ${codes}.`);
const done = noContentResponse('Done.');
const roleId = { roleId: UuidV7Schema } as const;

const change = (summary: string, pathParameters: Record<string, z.ZodType>, conflicts: string) =>
    ({
        summary,
        pathParameters,
        responses: {
            ...strict,
            204: done,
            404: errorResponse('A malformed id, or an absent role or relation.'),
            409: refusal(conflicts),
            503: unavailableResponse,
        },
    }) as const satisfies HttpOperationContract;

const create = (summary: string, pathParameters: Record<string, z.ZodType>) =>
    ({
        summary,
        pathParameters,
        body: CreateRoleBodySchema,
        responses: {
            ...strict,
            ...jsonBodyResponses,
            201: { description: 'Created (empty).', schema: CreateRoleResponseSchema },
            404: errorResponse('A malformed id.'),
            409: refusal('`role-already-exists` or `owner-scope-unavailable`'),
            503: unavailableResponse,
        },
    }) as const satisfies HttpOperationContract;

export const operatorRoleContracts = {
    createCustomerRole: create('Create an empty customer-owned role.', { customerId: CustomerIdSchema }),
    createTenantRole: create('Create an empty tenant-owned role.', { customerId: CustomerIdSchema, tenantId: TenantIdSchema }),
    deleteRole: change(
        'Delete an empty role (no rule and no holder left).',
        roleId,
        '`invalid-command` (the role still has a rule or a holder)'
    ),
    addPermission: change(
        'Allow one exact PermissionId on a role (imported, and approved for the owning customer).',
        { ...roleId, permissionId: PermissionIdSchema },
        '`permission-not-found` (not imported, or not approved for the owning customer), `permission-already-assigned` or `invalid-command`'
    ),
    removePermission: change('Remove an allow entry.', { ...roleId, permissionId: PermissionIdSchema }, '`invalid-command`'),
    addDeny: change(
        'Add one exact Deny rule to a role (the PermissionId must be imported).',
        { ...roleId, permissionId: PermissionIdSchema },
        '`permission-not-found` (not imported), `deny-already-exists` or `invalid-command`'
    ),
    removeDeny: change('Remove a Deny rule.', { ...roleId, permissionId: PermissionIdSchema }, '`invalid-command`'),
    assignRoleToUser: change(
        'Assign a role to a User.',
        { ...roleId, userId: UserIdSchema },
        '`role-conflict`, `principal-not-found`, `principal-unavailable`, `scope-unavailable`, `assignment-already-exists` or `invalid-command`'
    ),
    unassignRoleFromUser: change(
        'Remove a User’s role assignment.',
        { ...roleId, userId: UserIdSchema },
        '`last-administrator` or `invalid-command`'
    ),
    assignRoleToMachinePrincipal: change(
        'Assign a customer or tenant role to a machine principal of the same customer.',
        { ...roleId, servicePrincipalId: ServicePrincipalIdSchema },
        '`role-conflict`, `principal-not-found`, `principal-unavailable`, `scope-unavailable`, `assignment-already-exists` or `invalid-command`'
    ),
    unassignRoleFromMachinePrincipal: change(
        'Remove a machine principal’s role assignment.',
        { ...roleId, servicePrincipalId: ServicePrincipalIdSchema },
        '`last-administrator` or `invalid-command`'
    ),
} as const;
