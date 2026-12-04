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

import coreIdentityOrganizationSql from './migrations/001_core_identity_organization.sql?raw';
import type { SqliteMigrationDefinition } from './SqliteMigrationRunner';

/** Initial persisted IAM slice; sessions, RBAC, audit/outbox, and machines are added by later migrations. */
export const IAM_SQLITE_MIGRATIONS: readonly SqliteMigrationDefinition[] = Object.freeze([
    Object.freeze({
        version: 1,
        name: 'core-identity-organization-membership',
        sql: coreIdentityOrganizationSql,
    }),
]);
