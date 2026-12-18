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
import auditOutboxSql from './migrations/002_audit_outbox.sql?raw';
import customerSessionsSql from './migrations/003_customer_sessions.sql?raw';
import auditCoordinationSql from './migrations/004_audit_coordination_id.sql?raw';
import customerRefreshSql from './migrations/005_customer_refresh_credentials.sql?raw';
import sessionAuthenticationEvidenceSql from './migrations/006_session_authentication_evidence.sql?raw';
import initialPlatformOperatorBootstrapSql from './migrations/007_initial_platform_operator_bootstrap.sql?raw';
import auditPlatformScopeSql from './migrations/008_audit_platform_scope.sql?raw';
import customerLoginEligibilitySql from './migrations/009_customer_login_eligibility.sql?raw';
import customerSelectionContextsSql from './migrations/010_customer_selection_contexts.sql?raw';
import customerSelectionContextIdSql from './migrations/011_customer_selection_context_id.sql?raw';
import customerSessionAuthenticationConnectionSql from './migrations/012_customer_session_authentication_connection.sql?raw';
import auditCustomerSwitchMetadataSql from './migrations/013_audit_customer_switch_metadata.sql?raw';
import machinePrincipalsAndClientBindingsSql from './migrations/014_machine_principals_and_client_bindings.sql?raw';
import machinePrincipalAuditMetadataSql from './migrations/015_machine_principal_audit_metadata.sql?raw';
import machineTokenScopePolicySql from './migrations/016_machine_token_scope_policy.sql?raw';
import auditPermissionCatalogRevisionSql from './migrations/017_audit_permission_catalog_revision.sql?raw';
import removeSqliteBusinessTriggersSql from './migrations/018_remove_sqlite_business_triggers.sql?raw';
import permissionCatalogOperatorProvenanceSql from './migrations/019_permission_catalog_operator_provenance.sql?raw';
import scopedRolesAndAssignmentsSql from './migrations/020_scoped_roles_and_assignments.sql?raw';
import auditRoleManagementMetadataSql from './migrations/021_audit_role_management_metadata.sql?raw';
import membershipDisplayLabelSql from './migrations/022_membership_display_label.sql?raw';
import operatorSessionsSql from './migrations/023_operator_sessions.sql?raw';
import sessionCleanupIndexesSql from './migrations/024_session_cleanup_indexes.sql?raw';
import maintenanceLeasesSql from './migrations/025_maintenance_leases.sql?raw';
import organizationEventIngestionSql from './migrations/026_organization_event_ingestion.sql?raw';
import authenticationConfigurationAuditSql from './migrations/027_authentication_configuration_audit.sql?raw';
import organizationSyncSql from './migrations/028_organization_sync.sql?raw';
import type { SqliteMigrationDefinition } from './SqliteMigrationRunner';

/** Persisted IAM slices; complete machine token flows remain outstanding. */
export const IAM_SQLITE_MIGRATIONS: readonly SqliteMigrationDefinition[] = Object.freeze([
    Object.freeze({
        version: 1,
        name: 'core-identity-organization-membership',
        sql: coreIdentityOrganizationSql,
    }),
    Object.freeze({
        version: 2,
        name: 'transactional-audit-outbox',
        sql: auditOutboxSql,
    }),
    Object.freeze({
        version: 3,
        name: 'customer-session-activity',
        sql: customerSessionsSql,
    }),
    Object.freeze({
        version: 4,
        name: 'audit-coordination-id',
        sql: auditCoordinationSql,
    }),
    Object.freeze({
        version: 5,
        name: 'customer-refresh-credentials',
        sql: customerRefreshSql,
    }),
    Object.freeze({
        version: 6,
        name: 'session-authentication-evidence',
        sql: sessionAuthenticationEvidenceSql,
    }),
    Object.freeze({
        version: 7,
        name: 'initial-platform-operator-bootstrap',
        sql: initialPlatformOperatorBootstrapSql,
    }),
    Object.freeze({
        version: 8,
        name: 'audit-platform-scope',
        sql: auditPlatformScopeSql,
    }),
    Object.freeze({
        version: 9,
        name: 'customer-login-eligibility-policy',
        sql: customerLoginEligibilitySql,
    }),
    Object.freeze({
        version: 10,
        name: 'customer-selection-contexts',
        sql: customerSelectionContextsSql,
    }),
    Object.freeze({
        version: 11,
        name: 'customer-selection-context-id',
        sql: customerSelectionContextIdSql,
    }),
    Object.freeze({
        version: 12,
        name: 'customer-session-authentication-connection',
        sql: customerSessionAuthenticationConnectionSql,
    }),
    Object.freeze({
        version: 13,
        name: 'audit-customer-switch-metadata',
        sql: auditCustomerSwitchMetadataSql,
    }),
    Object.freeze({
        version: 14,
        name: 'machine-principals-and-client-bindings',
        sql: machinePrincipalsAndClientBindingsSql,
    }),
    Object.freeze({
        version: 15,
        name: 'machine-principal-audit-metadata',
        sql: machinePrincipalAuditMetadataSql,
    }),
    Object.freeze({
        version: 16,
        name: 'machine-token-scope-policy',
        sql: machineTokenScopePolicySql,
    }),
    Object.freeze({
        version: 17,
        name: 'audit-permission-catalog-revision',
        sql: auditPermissionCatalogRevisionSql,
    }),
    Object.freeze({
        version: 18,
        name: 'remove-sqlite-business-triggers',
        sql: removeSqliteBusinessTriggersSql,
    }),
    Object.freeze({
        version: 19,
        name: 'permission-catalog-operator-provenance',
        sql: permissionCatalogOperatorProvenanceSql,
    }),
    Object.freeze({
        version: 20,
        name: 'scoped-roles-and-assignments',
        sql: scopedRolesAndAssignmentsSql,
    }),
    Object.freeze({
        version: 21,
        name: 'audit-role-management-metadata',
        sql: auditRoleManagementMetadataSql,
    }),
    Object.freeze({
        version: 22,
        name: 'membership-display-label',
        sql: membershipDisplayLabelSql,
    }),
    Object.freeze({
        version: 23,
        name: 'operator-sessions',
        sql: operatorSessionsSql,
    }),
    Object.freeze({
        version: 24,
        name: 'session-cleanup-indexes',
        sql: sessionCleanupIndexesSql,
    }),
    Object.freeze({
        version: 25,
        name: 'maintenance-leases',
        sql: maintenanceLeasesSql,
    }),
    Object.freeze({
        version: 26,
        name: 'organization-event-ingestion',
        sql: organizationEventIngestionSql,
    }),
    Object.freeze({
        version: 27,
        name: 'authentication-configuration-audit',
        sql: authenticationConfigurationAuditSql,
    }),
    Object.freeze({
        version: 28,
        name: 'organization-sync',
        sql: organizationSyncSql,
    }),
]);
