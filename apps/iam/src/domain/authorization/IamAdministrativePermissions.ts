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

import { RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE } from './PermissionCatalogManifest';

/**
 * IAM's own administrative permissions form a built-in catalog: they are defined here, not imported from a
 * manifest, and are never operator-approved per customer (every customer has its own Customer IAM Admin role by
 * definition). They are decidable only at customer scope, so one customer's admin can never act on another's.
 * The set grows only by an explicit, documented freeze; unknown `bc-iam` identifiers stay unknown and denied.
 */
export const IAM_ADMINISTRATIVE_PERMISSIONS = Object.freeze({
    roleRead: `${RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE}:role.read`,
    membershipRead: `${RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE}:membership.read`,
    assignmentRead: `${RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE}:assignment.read`,
    membershipWrite: `${RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE}:membership.write`,
    assignmentWrite: `${RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE}:assignment.write`,
} as const);

const ADMINISTRATIVE_PERMISSION_IDS: ReadonlySet<string> = new Set(Object.values(IAM_ADMINISTRATIVE_PERMISSIONS));

export const isIamAdministrativePermissionId = (permissionId: unknown): permissionId is string =>
    typeof permissionId === 'string' && ADMINISTRATIVE_PERMISSION_IDS.has(permissionId);

/** Reserved name of each customer's predefined administrator role (a customer-scoped role of that customer). */
export const CUSTOMER_IAM_ADMIN_ROLE_NAME = 'customer-iam-admin';

/** The frozen permission set of the Customer IAM Admin role: three reads, the membership write (ADR-056) and the assignment write (ADR-059). */
export const CUSTOMER_IAM_ADMIN_PERMISSION_IDS: readonly string[] = Object.freeze([
    IAM_ADMINISTRATIVE_PERMISSIONS.roleRead,
    IAM_ADMINISTRATIVE_PERMISSIONS.membershipRead,
    IAM_ADMINISTRATIVE_PERMISSIONS.assignmentRead,
    IAM_ADMINISTRATIVE_PERMISSIONS.membershipWrite,
    IAM_ADMINISTRATIVE_PERMISSIONS.assignmentWrite,
]);
