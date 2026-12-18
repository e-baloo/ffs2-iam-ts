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

import type { ReadinessMonitor } from '../../../health/ReadinessMonitor';
import type { IamProcessRole } from '../../../process/ProcessRole';
import type { DatabaseReadinessPort } from '../DatabaseReadinessPort';
import { createDiToken } from '../../../types/DiToken';
import type { ClockPort } from '../ClockPort';
import type { AuditWriteMetricsPort } from '../AuditWriteMetricsPort';
import type { AuditRetentionMaintenancePort } from '../AuditRetentionMaintenancePort';
import type { SessionRetentionMaintenancePort } from '../SessionRetentionMaintenancePort';
import type { MaintenanceLeasePort } from '../MaintenanceLeasePort';
import type { SessionRetentionCleanupService } from '../../maintenance/SessionRetentionCleanupService';
import type { AuditRetentionCleanupService } from '../../maintenance/AuditRetentionCleanupService';
import type { CustomerConfigPort } from '../CustomerConfigPort';
import type { DurationParserPort } from '../DurationParserPort';
import type { IamUnitOfWorkPort } from '../IamTransactionPort';
import type { OutboxDeliveryPort } from '../OutboxDeliveryPort';
import type { OutboxMetricsPort } from '../OutboxMetricsPort';
import type { OutboxPublisherPort } from '../OutboxPublisherPort';
import type { OrganizationDirectoryPort } from '../OrganizationDirectoryPort';
import type { UuidV7Port } from '../UuidV7Port';
import type { RefreshCredentialPort } from '../RefreshCredentialPort';
import type { AuditFailureLoggerPort } from '../AuditFailureLoggerPort';
import type { AuditSamplingLoggerPort } from '../AuditSamplingLoggerPort';
import type { AuthorizationDecisionAuditEventFactoryPort } from '../AuthorizationDecisionAuditEventFactoryPort';
import type { AuthorizationDecisionDenialRecorderPort } from '../../authorization/RecordAuthorizationDecisionDenialService';
import type { MachineTokenIssuanceRecorderPort } from '../../machines/RecordMachineTokenIssuanceService';
import type { UserIdentityAuditEventFactoryPort } from '../UserIdentityAuditEventFactoryPort';
import type { MembershipAuditEventFactoryPort } from '../MembershipAuditEventFactoryPort';
import type { AuthenticationConfigurationAuditEventFactoryPort } from '../AuthenticationConfigurationAuditEventFactoryPort';
import type { ManageAuthenticationConfigurationService } from '../../authentication/ManageAuthenticationConfigurationService';
import type { MachinePrincipalAuditEventFactoryPort } from '../MachinePrincipalAuditEventFactoryPort';
import type { PermissionCatalogAuditEventFactoryPort } from '../PermissionCatalogAuditEventFactoryPort';
import type { ApprovePermissionCatalogService } from '../../authorization/ApprovePermissionCatalogService';
import type { RoleManagementAuditEventFactoryPort } from '../RoleManagementAuditEventFactoryPort';
import type { ManageRolesService } from '../../authorization/ManageRolesService';
import type { AddMachineClientBindingService } from '../../machines/AddMachineClientBindingService';
import type { ProvisionUserByOperatorService } from '../../identities/ProvisionUserByOperatorService';
import type { CreateCustomerMembershipByOperatorService } from '../../memberships/CreateCustomerMembershipByOperatorService';
import type { CreateTenantMembershipByOperatorService } from '../../memberships/CreateTenantMembershipByOperatorService';
import type { CreateMachinePrincipalService } from '../../machines/CreateMachinePrincipalService';
import type { ReadMachinePrincipalsService } from '../../machines/ReadMachinePrincipalsService';
import type { RetireMachineClientBindingService } from '../../machines/RetireMachineClientBindingService';
import type { RetireMachinePrincipalService } from '../../machines/RetireMachinePrincipalService';
import type { ManageRolePermissionsService } from '../../authorization/ManageRolePermissionsService';
import type { ManageRoleAssignmentsService } from '../../authorization/ManageRoleAssignmentsService';
import type { AssignUserRoleService } from '../../authorization/AssignUserRoleService';
import type { RemoveUserRoleAssignmentService } from '../../authorization/RemoveUserRoleAssignmentService';
import type { ProvisionCustomerIamAdminService } from '../../authorization/ProvisionCustomerIamAdminService';
import type { RevokePermissionCatalogApprovalService } from '../../authorization/RevokePermissionCatalogApprovalService';
import type { HumanHttpConfiguration } from '../../../adapters/outbound/config/HumanHttpConfiguration';
import type { ListCustomerSelectionOptionsService } from '../../customer-selection/ListCustomerSelectionOptionsService';
import type { ConfirmCustomerSelectionService } from '../../customer-selection/ConfirmCustomerSelectionService';
import type { CancelCustomerSelectionContextService } from '../../customer-selection/CancelCustomerSelectionContextService';
import type { ImportPermissionCatalogService } from '../../authorization/ImportPermissionCatalogService';
import type { CustomerSessionAuditEventFactoryPort } from '../CustomerSessionAuditEventFactoryPort';
import type { OperatorSessionAuditEventFactoryPort } from '../OperatorSessionAuditEventFactoryPort';
import type { OperatorAccessTokenPort, OperatorAccessTokenVerifierPort } from '../OperatorAccessTokenPort';
import type { KeycloakBootstrapFlowPort } from '../../authentication/KeycloakBootstrapFlowPort';
import type { AuthenticateCustomerAccessTokenService } from '../../authentication/AuthenticateCustomerAccessTokenService';
import type { AuthorizeCustomerOperationService } from '../../authorization/AuthorizeCustomerOperationService';
import type { MachineTokenIssuanceDenialRecorderPort } from '../../machines/RecordMachineTokenIssuanceDenialService';
import type { ManagePlatformOperatorService } from '../../identities/ManagePlatformOperatorService';
import type { ApplyOrganizationEventService } from '../../organization/ApplyOrganizationEventService';
import type { OrganizationAuditEventFactoryPort } from '../OrganizationAuditEventFactoryPort';
import type { ReadPermissionCatalogsService } from '../../authorization/ReadPermissionCatalogsService';
import type { ListPlatformOperatorsService } from '../../authorization/ListPlatformOperatorsService';
import type { ManageUserStatusService } from '../../identities/ManageUserStatusService';
import type { PlatformOperatorBindingAuditEventFactoryPort } from '../PlatformOperatorBindingAuditEventFactoryPort';
import type { AuthorizePlatformOperatorService } from '../../authorization/AuthorizePlatformOperatorService';
import type { SynchronizeProviderAccountStatusService } from '../../maintenance/SynchronizeProviderAccountStatusService';
import type { SetMembershipStatusService } from '../../memberships/SetMembershipStatusService';
import type { SetMembershipDisplayLabelService } from '../../memberships/SetMembershipDisplayLabelService';
import type { ReadCustomerRoleService } from '../../authorization/ReadCustomerRoleService';
import type { ListMembershipsService } from '../../authorization/ListMembershipsService';
import type { ListRoleAssignmentsService } from '../../authorization/ListRoleAssignmentsService';
import type { ListCustomerRolesService } from '../../authorization/ListCustomerRolesService';
import type { RefreshCustomerSessionService } from '../../sessions/RefreshCustomerSessionService';
import type { CreateOperatorSessionService } from '../../operator-sessions/CreateOperatorSessionService';
import type { RefreshOperatorSessionService } from '../../operator-sessions/RefreshOperatorSessionService';
import type { LogoutOperatorSessionService } from '../../operator-sessions/LogoutOperatorSessionService';
import type { SwitchCustomerSessionService } from '../../sessions/SwitchCustomerSessionService';
import type { KeycloakHumanLoginFlowPort } from '../../authentication/KeycloakHumanLoginFlowPort';
import type { KeycloakOperatorLoginFlowPort } from '../../operator-sessions/CompleteKeycloakOperatorLoginFlowService';
import type { AccessTokenPublicKeySetPort } from '../AccessTokenPublicKeySetPort';
import type { CustomerAccessTokenPort, CustomerAccessTokenVerifierPort } from '../CustomerAccessTokenPort';
import type { CustomerAccessTokenRuntimePort } from '../CustomerAccessTokenRuntimeConfigurationPort';
import type { MachineClientCredentialsAuthenticatorPort } from '../MachineClientCredentialsAuthenticatorPort';
import type { AuthenticateMachineClientCredentialsService } from '../../machines/AuthenticateMachineClientCredentialsService';
import type { MachineAccessTokenSignerPort, MachineAccessTokenVerifierPort } from '../MachineAccessTokenPort';
import type { MachineTokenScopePolicyPort } from '../MachineTokenScopePolicyPort';
import type { IssueMachineAccessTokenService } from '../../machines/IssueMachineAccessTokenService';
import type { AuthorizeMachineOperationService } from '../../machines/AuthorizeMachineOperationService';
import type { AuthenticateMachineAccessTokenService } from '../../machines/AuthenticateMachineAccessTokenService';

/** Sole owner of shared technical token declarations in this application composition. */
export const COMMON_DI_TOKENS = Object.freeze({
    CLOCK: createDiToken<ClockPort>({ bc: 'common', binding: 'clock' }),
    DURATION_PARSER: createDiToken<DurationParserPort>({ bc: 'common', binding: 'duration-parser' }),
    UUID_V7: createDiToken<UuidV7Port>({ bc: 'common', binding: 'uuid-v7' }),
    REFRESH_CREDENTIALS: createDiToken<RefreshCredentialPort>({ bc: 'common', binding: 'refresh-credentials' }),
});

/** IAM composition tokens; configuration does not widen business identifier types. */
export const IAM_DI_TOKENS = Object.freeze({
    PROCESS_ROLE: createDiToken<IamProcessRole>({ bc: 'iam', binding: 'process-role' }),
    DATABASE_READINESS: createDiToken<DatabaseReadinessPort>({ bc: 'iam', binding: 'database-readiness' }),
    READINESS_MONITOR: createDiToken<ReadinessMonitor>({ bc: 'iam', binding: 'readiness-monitor' }),
    SQLITE_DATABASE_PATH: createDiToken<string>({ bc: 'iam', binding: 'sqlite-database-path' }),
    SQLITE_RUNTIME: createDiToken<IamUnitOfWorkPort>({ bc: 'iam', binding: 'sqlite-runtime' }),
    OUTBOX_DELIVERY: createDiToken<OutboxDeliveryPort>({ bc: 'iam', binding: 'outbox-delivery' }),
    OUTBOX_METRICS: createDiToken<OutboxMetricsPort>({ bc: 'iam', binding: 'outbox-metrics' }),
    OUTBOX_PUBLISHER: createDiToken<OutboxPublisherPort>({ bc: 'iam', binding: 'outbox-publisher' }),
    CUSTOMER_CONFIG: createDiToken<CustomerConfigPort>({ bc: 'iam', binding: 'customer-config' }),
    AUDIT_WRITE_METRICS: createDiToken<AuditWriteMetricsPort>({ bc: 'iam', binding: 'audit-write-metrics' }),
    AUDIT_FAILURE_LOGGER: createDiToken<AuditFailureLoggerPort>({ bc: 'iam', binding: 'audit-failure-logger' }),
    AUDIT_SAMPLING_LOGGER: createDiToken<AuditSamplingLoggerPort>({ bc: 'iam', binding: 'audit-sampling-logger' }),
    AUTHORIZATION_DECISION_AUDIT_EVENTS: createDiToken<AuthorizationDecisionAuditEventFactoryPort>({
        bc: 'iam',
        binding: 'authorization-decision-audit-events',
    }),
    AUTHORIZATION_DECISION_DENIAL_RECORDER: createDiToken<AuthorizationDecisionDenialRecorderPort>({
        bc: 'iam',
        binding: 'authorization-decision-denial-recorder',
    }),
    MACHINE_TOKEN_ISSUANCE_RECORDER: createDiToken<MachineTokenIssuanceRecorderPort>({
        bc: 'iam',
        binding: 'machine-token-issuance-recorder',
    }),
    MAINTENANCE_LEASES: createDiToken<MaintenanceLeasePort>({ bc: 'iam', binding: 'maintenance-leases' }),
    /** Random identity of this process for maintenance leases; never reused across restarts. */
    MAINTENANCE_WORKER_ID: createDiToken<string>({ bc: 'iam', binding: 'maintenance-worker-id' }),
    SESSION_RETENTION_MAINTENANCE: createDiToken<SessionRetentionMaintenancePort>({
        bc: 'iam',
        binding: 'session-retention-maintenance',
    }),
    SESSION_RETENTION_CLEANUP: createDiToken<SessionRetentionCleanupService>({
        bc: 'iam',
        binding: 'session-retention-cleanup',
    }),
    AUDIT_RETENTION_MAINTENANCE: createDiToken<AuditRetentionMaintenancePort>({
        bc: 'iam',
        binding: 'audit-retention-maintenance',
    }),
    AUDIT_RETENTION_CLEANUP: createDiToken<AuditRetentionCleanupService>({
        bc: 'iam',
        binding: 'audit-retention-cleanup',
    }),
    USER_IDENTITY_AUDIT_EVENTS: createDiToken<UserIdentityAuditEventFactoryPort>({
        bc: 'iam',
        binding: 'user-identity-audit-events',
    }),
    MEMBERSHIP_AUDIT_EVENTS: createDiToken<MembershipAuditEventFactoryPort>({
        bc: 'iam',
        binding: 'membership-audit-events',
    }),
    CUSTOMER_SESSION_AUDIT_EVENTS: createDiToken<CustomerSessionAuditEventFactoryPort>({
        bc: 'iam',
        binding: 'customer-session-audit-events',
    }),
    OPERATOR_SESSION_AUDIT_EVENTS: createDiToken<OperatorSessionAuditEventFactoryPort>({
        bc: 'iam',
        binding: 'operator-session-audit-events',
    }),
    MACHINE_PRINCIPAL_AUDIT_EVENTS: createDiToken<MachinePrincipalAuditEventFactoryPort>({
        bc: 'iam',
        binding: 'machine-principal-audit-events',
    }),
    AUTHENTICATION_CONFIGURATION_AUDIT_EVENTS: createDiToken<AuthenticationConfigurationAuditEventFactoryPort>({
        bc: 'iam',
        binding: 'authentication-configuration-audit-events',
    }),
    PERMISSION_CATALOG_AUDIT_EVENTS: createDiToken<PermissionCatalogAuditEventFactoryPort>({
        bc: 'iam',
        binding: 'permission-catalog-audit-events',
    }),
    ROLE_MANAGEMENT_AUDIT_EVENTS: createDiToken<RoleManagementAuditEventFactoryPort>({
        bc: 'iam',
        binding: 'role-management-audit-events',
    }),
    ROLE_MANAGER: createDiToken<ManageRolesService | null>({ bc: 'iam', binding: 'role-manager' }),
    ROLE_PERMISSION_MANAGER: createDiToken<ManageRolePermissionsService | null>({
        bc: 'iam',
        binding: 'role-permission-manager',
    }),
    ROLE_ASSIGNMENT_MANAGER: createDiToken<ManageRoleAssignmentsService | null>({
        bc: 'iam',
        binding: 'role-assignment-manager',
    }),
    PLATFORM_OPERATOR_AUTHORIZER: createDiToken<AuthorizePlatformOperatorService | null>({
        bc: 'iam',
        binding: 'platform-operator-authorizer',
    }),
    PLATFORM_OPERATOR_BINDING_AUDIT_EVENTS: createDiToken<PlatformOperatorBindingAuditEventFactoryPort>({
        bc: 'iam',
        binding: 'platform-operator-binding-audit-events',
    }),
    ORGANIZATION_AUDIT_EVENTS: createDiToken<OrganizationAuditEventFactoryPort>({ bc: 'iam', binding: 'organization-audit-events' }),
    ORGANIZATION_EVENT_APPLIER: createDiToken<ApplyOrganizationEventService>({ bc: 'iam', binding: 'organization-event-applier' }),
    OPERATOR_USER_PROVISIONER: createDiToken<ProvisionUserByOperatorService | null>({ bc: 'iam', binding: 'operator-user-provisioner' }),
    OPERATOR_CUSTOMER_MEMBERSHIP_CREATOR: createDiToken<CreateCustomerMembershipByOperatorService | null>({
        bc: 'iam',
        binding: 'operator-customer-membership-creator',
    }),
    OPERATOR_TENANT_MEMBERSHIP_CREATOR: createDiToken<CreateTenantMembershipByOperatorService | null>({
        bc: 'iam',
        binding: 'operator-tenant-membership-creator',
    }),
    AUTHENTICATION_CONFIGURATION_MANAGER: createDiToken<ManageAuthenticationConfigurationService | null>({
        bc: 'iam',
        binding: 'authentication-configuration-manager',
    }),
    MACHINE_PRINCIPAL_CREATOR: createDiToken<CreateMachinePrincipalService | null>({ bc: 'iam', binding: 'machine-principal-creator' }),
    MACHINE_BINDING_ADDER: createDiToken<AddMachineClientBindingService | null>({ bc: 'iam', binding: 'machine-binding-adder' }),
    MACHINE_BINDING_RETIRER: createDiToken<RetireMachineClientBindingService | null>({ bc: 'iam', binding: 'machine-binding-retirer' }),
    MACHINE_PRINCIPAL_RETIRER: createDiToken<RetireMachinePrincipalService | null>({ bc: 'iam', binding: 'machine-principal-retirer' }),
    MACHINE_PRINCIPAL_READER: createDiToken<ReadMachinePrincipalsService>({ bc: 'iam', binding: 'machine-principal-reader' }),
    PERMISSION_CATALOG_READER: createDiToken<ReadPermissionCatalogsService>({ bc: 'iam', binding: 'permission-catalog-reader' }),
    PLATFORM_OPERATOR_LISTER: createDiToken<ListPlatformOperatorsService>({ bc: 'iam', binding: 'platform-operator-lister' }),
    PLATFORM_OPERATOR_MANAGER: createDiToken<ManagePlatformOperatorService | null>({
        bc: 'iam',
        binding: 'platform-operator-manager',
    }),
    USER_STATUS_MANAGER: createDiToken<ManageUserStatusService | null>({ bc: 'iam', binding: 'user-status-manager' }),
    PROVIDER_ACCOUNT_STATUS_SYNCHRONIZER: createDiToken<SynchronizeProviderAccountStatusService | null>({
        bc: 'iam',
        binding: 'provider-account-status-synchronizer',
    }),
    CUSTOMER_IAM_ADMIN_PROVISIONER: createDiToken<ProvisionCustomerIamAdminService | null>({
        bc: 'iam',
        binding: 'customer-iam-admin-provisioner',
    }),
    USER_ROLE_ASSIGNER: createDiToken<AssignUserRoleService>({ bc: 'iam', binding: 'user-role-assigner' }),
    USER_ROLE_ASSIGNMENT_REMOVER: createDiToken<RemoveUserRoleAssignmentService>({
        bc: 'iam',
        binding: 'user-role-assignment-remover',
    }),
    PERMISSION_CATALOG_APPROVER: createDiToken<ApprovePermissionCatalogService | null>({
        bc: 'iam',
        binding: 'permission-catalog-approver',
    }),
    PERMISSION_CATALOG_REVOKER: createDiToken<RevokePermissionCatalogApprovalService | null>({
        bc: 'iam',
        binding: 'permission-catalog-revoker',
    }),
    PERMISSION_CATALOG_IMPORTER: createDiToken<ImportPermissionCatalogService | null>({
        bc: 'iam',
        binding: 'permission-catalog-importer',
    }),
    MACHINE_CLIENT_CREDENTIALS_AUTHENTICATOR: createDiToken<MachineClientCredentialsAuthenticatorPort | null>({
        bc: 'iam',
        binding: 'machine-client-credentials-authenticator',
    }),
    MACHINE_CLIENT_CREDENTIALS_FLOW: createDiToken<AuthenticateMachineClientCredentialsService | null>({
        bc: 'iam',
        binding: 'machine-client-credentials-flow',
    }),
    MACHINE_ACCESS_TOKEN_SIGNER: createDiToken<MachineAccessTokenSignerPort | null>({
        bc: 'iam',
        binding: 'machine-access-token-signer',
    }),
    MACHINE_ACCESS_TOKEN_VERIFIER: createDiToken<MachineAccessTokenVerifierPort | null>({
        bc: 'iam',
        binding: 'machine-access-token-verifier',
    }),
    MACHINE_TOKEN_SCOPE_POLICY: createDiToken<MachineTokenScopePolicyPort | null>({
        bc: 'iam',
        binding: 'machine-token-scope-policy',
    }),
    MACHINE_TOKEN_DENIAL_RECORDER: createDiToken<MachineTokenIssuanceDenialRecorderPort>({
        bc: 'iam',
        binding: 'machine-token-denial-recorder',
    }),
    MACHINE_TOKEN_ISSUANCE_FLOW: createDiToken<IssueMachineAccessTokenService | null>({
        bc: 'iam',
        binding: 'machine-token-issuance-flow',
    }),
    MACHINE_ACCESS_TOKEN_AUTHENTICATOR: createDiToken<AuthenticateMachineAccessTokenService | null>({
        bc: 'iam',
        binding: 'machine-access-token-authenticator',
    }),
    CUSTOMER_ACCESS_TOKEN_SIGNER: createDiToken<CustomerAccessTokenPort | null>({
        bc: 'iam',
        binding: 'customer-access-token-signer',
    }),
    CUSTOMER_ACCESS_TOKEN_VERIFIER: createDiToken<CustomerAccessTokenVerifierPort | null>({
        bc: 'iam',
        binding: 'customer-access-token-verifier',
    }),
    OPERATOR_ACCESS_TOKEN_SIGNER: createDiToken<OperatorAccessTokenPort | null>({
        bc: 'iam',
        binding: 'operator-access-token-signer',
    }),
    OPERATOR_ACCESS_TOKEN_VERIFIER: createDiToken<OperatorAccessTokenVerifierPort | null>({
        bc: 'iam',
        binding: 'operator-access-token-verifier',
    }),
    ACCESS_TOKEN_PUBLIC_KEY_SET: createDiToken<AccessTokenPublicKeySetPort | null>({
        bc: 'iam',
        binding: 'access-token-public-key-set',
    }),
    CUSTOMER_ACCESS_TOKEN_RUNTIME: createDiToken<
        (CustomerAccessTokenPort & CustomerAccessTokenVerifierPort & CustomerAccessTokenRuntimePort) | null
    >({
        bc: 'iam',
        binding: 'customer-access-token-runtime',
    }),
    CUSTOMER_ACCESS_TOKEN_AUTHENTICATOR: createDiToken<AuthenticateCustomerAccessTokenService | null>({
        bc: 'iam',
        binding: 'customer-access-token-authenticator',
    }),
    CUSTOMER_OPERATION_AUTHORIZER: createDiToken<AuthorizeCustomerOperationService | null>({
        bc: 'iam',
        binding: 'customer-operation-authorizer',
    }),
    MACHINE_OPERATION_AUTHORIZER: createDiToken<AuthorizeMachineOperationService | null>({
        bc: 'iam',
        binding: 'machine-operation-authorizer',
    }),
    HUMAN_HTTP_CONFIGURATION: createDiToken<HumanHttpConfiguration | null>({
        bc: 'iam',
        binding: 'human-http-configuration',
    }),
    CUSTOMER_SELECTION_LISTER: createDiToken<ListCustomerSelectionOptionsService | null>({
        bc: 'iam',
        binding: 'customer-selection-lister',
    }),
    CUSTOMER_SELECTION_CONFIRMER: createDiToken<ConfirmCustomerSelectionService | null>({
        bc: 'iam',
        binding: 'customer-selection-confirmer',
    }),
    CUSTOMER_SELECTION_CANCELLER: createDiToken<CancelCustomerSelectionContextService | null>({
        bc: 'iam',
        binding: 'customer-selection-canceller',
    }),
    CUSTOMER_MEMBERSHIP_LISTER: createDiToken<ListMembershipsService>({
        bc: 'iam',
        binding: 'customer-membership-lister',
    }),
    MEMBERSHIP_STATUS_SETTER: createDiToken<SetMembershipStatusService>({ bc: 'iam', binding: 'membership-status-setter' }),
    MEMBERSHIP_LABEL_SETTER: createDiToken<SetMembershipDisplayLabelService>({
        bc: 'iam',
        binding: 'membership-label-setter',
    }),
    CUSTOMER_ROLE_READER: createDiToken<ReadCustomerRoleService>({
        bc: 'iam',
        binding: 'customer-role-reader',
    }),
    ROLE_ASSIGNMENT_LISTER: createDiToken<ListRoleAssignmentsService>({
        bc: 'iam',
        binding: 'role-assignment-lister',
    }),
    CUSTOMER_ROLE_LISTER: createDiToken<ListCustomerRolesService>({
        bc: 'iam',
        binding: 'customer-role-lister',
    }),
    OPERATOR_SESSION_CREATOR: createDiToken<CreateOperatorSessionService | null>({
        bc: 'iam',
        binding: 'operator-session-creator',
    }),
    OPERATOR_SESSION_REFRESHER: createDiToken<RefreshOperatorSessionService | null>({
        bc: 'iam',
        binding: 'operator-session-refresher',
    }),
    OPERATOR_SESSION_LOGOUT: createDiToken<LogoutOperatorSessionService | null>({
        bc: 'iam',
        binding: 'operator-session-logout',
    }),
    CUSTOMER_SESSION_REFRESHER: createDiToken<RefreshCustomerSessionService | null>({
        bc: 'iam',
        binding: 'customer-session-refresher',
    }),
    CUSTOMER_SESSION_SWITCHER: createDiToken<SwitchCustomerSessionService | null>({
        bc: 'iam',
        binding: 'customer-session-switcher',
    }),
    KEYCLOAK_HUMAN_LOGIN_FLOW: createDiToken<KeycloakHumanLoginFlowPort | null>({
        bc: 'iam',
        binding: 'keycloak-human-login-flow',
    }),
    KEYCLOAK_OPERATOR_LOGIN_FLOW: createDiToken<KeycloakOperatorLoginFlowPort | null>({
        bc: 'iam',
        binding: 'keycloak-operator-login-flow',
    }),
    OPERATOR_LOGIN_SIGNED_IN_PATH: createDiToken<string | null>({
        bc: 'iam',
        binding: 'operator-login-signed-in-path',
    }),
    ORGANIZATION_DIRECTORY: createDiToken<OrganizationDirectoryPort>({
        bc: 'iam',
        binding: 'organization-directory',
    }),
    KEYCLOAK_BOOTSTRAP_FLOW: createDiToken<KeycloakBootstrapFlowPort>({
        bc: 'iam',
        binding: 'keycloak-bootstrap-flow',
    }),
});
