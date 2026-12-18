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

import { Module } from '@nestjs/common';
import { Iso8601DurationParserAdapter } from './adapters/outbound/durations/Iso8601DurationParserAdapter';
import { NodeUuidV7Adapter } from './adapters/outbound/crypto/NodeUuidV7Adapter';
import { NodeRefreshCredentialAdapter } from './adapters/outbound/crypto/NodeRefreshCredentialAdapter';
import { AtomicCustomerAccessTokenAdapter } from './adapters/outbound/crypto/AtomicCustomerAccessTokenAdapter';
import { NodeSelectionCredentialAdapter } from './adapters/outbound/crypto/NodeSelectionCredentialAdapter';
import { ConsoleAuditFailureLoggerAdapter } from './adapters/outbound/logging/ConsoleAuditFailureLoggerAdapter';
import { ConsoleAuditSamplingLoggerAdapter } from './adapters/outbound/logging/ConsoleAuditSamplingLoggerAdapter';
import { CatalogAuthorizationDecisionAuditEventFactoryAdapter } from './adapters/outbound/audit/CatalogAuthorizationDecisionAuditEventFactoryAdapter';
import {
    RecordAuthorizationDecisionDenialService,
    type AuthorizationDecisionDenialRecorderPort,
} from './application/authorization/RecordAuthorizationDecisionDenialService';
import {
    RecordMachineTokenIssuanceService,
    type MachineTokenIssuanceRecorderPort,
} from './application/machines/RecordMachineTokenIssuanceService';
import type { AuditSamplingLoggerPort } from './application/ports/AuditSamplingLoggerPort';
import type { AuthorizationDecisionAuditEventFactoryPort } from './application/ports/AuthorizationDecisionAuditEventFactoryPort';
import { CatalogUserIdentityAuditEventFactoryAdapter } from './adapters/outbound/audit/CatalogUserIdentityAuditEventFactoryAdapter';
import { CatalogPlatformOperatorBootstrapAuditEventFactoryAdapter } from './adapters/outbound/audit/CatalogPlatformOperatorBootstrapAuditEventFactoryAdapter';
import { CatalogMembershipAuditEventFactoryAdapter } from './adapters/outbound/audit/CatalogMembershipAuditEventFactoryAdapter';
import { CatalogCustomerSessionAuditEventFactoryAdapter } from './adapters/outbound/audit/CatalogCustomerSessionAuditEventFactoryAdapter';
import { CatalogCustomerSelectionAuditEventFactoryAdapter } from './adapters/outbound/audit/CatalogCustomerSelectionAuditEventFactoryAdapter';
import { CatalogAuthenticationConfigurationAuditEventFactoryAdapter } from './adapters/outbound/audit/CatalogAuthenticationConfigurationAuditEventFactoryAdapter';
import { ManageAuthenticationConfigurationService } from './application/authentication/ManageAuthenticationConfigurationService';
import type { AuthenticationConfigurationAuditEventFactoryPort } from './application/ports/AuthenticationConfigurationAuditEventFactoryPort';
import { CatalogMachinePrincipalAuditEventFactoryAdapter } from './adapters/outbound/audit/CatalogMachinePrincipalAuditEventFactoryAdapter';
import { CatalogPermissionCatalogAuditEventFactoryAdapter } from './adapters/outbound/audit/CatalogPermissionCatalogAuditEventFactoryAdapter';
import { ApprovePermissionCatalogService } from './application/authorization/ApprovePermissionCatalogService';
import { ManageRoleAssignmentsService } from './application/authorization/ManageRoleAssignmentsService';
import { AssignUserRoleService } from './application/authorization/AssignUserRoleService';
import { RemoveUserRoleAssignmentService } from './application/authorization/RemoveUserRoleAssignmentService';
import { ProvisionCustomerIamAdminService } from './application/authorization/ProvisionCustomerIamAdminService';
import { ManageRolePermissionsService } from './application/authorization/ManageRolePermissionsService';
import { ManageRolesService } from './application/authorization/ManageRolesService';
import { CatalogRoleManagementAuditEventFactoryAdapter } from './adapters/outbound/audit/CatalogRoleManagementAuditEventFactoryAdapter';
import type { RoleManagementAuditEventFactoryPort } from './application/ports/RoleManagementAuditEventFactoryPort';
import { AuthorizeMachineOperationService } from './application/machines/AuthorizeMachineOperationService';
import { AuthorizeCustomerOperationService } from './application/authorization/AuthorizeCustomerOperationService';
import { RevokePermissionCatalogApprovalService } from './application/authorization/RevokePermissionCatalogApprovalService';
import { ImportPermissionCatalogService } from './application/authorization/ImportPermissionCatalogService';
import { PreparePermissionCatalogImportService } from './application/permissions/PreparePermissionCatalogImportService';
import { NodePermissionCatalogManifestDigestAdapter } from './adapters/outbound/crypto/NodePermissionCatalogManifestDigestAdapter';
import { ProvisionUserIdentityService } from './application/identities/ProvisionUserIdentityService';
import { ManagePlatformOperatorService } from './application/identities/ManagePlatformOperatorService';
import { ListPlatformOperatorsService } from './application/authorization/ListPlatformOperatorsService';
import { ApplyOrganizationEventService } from './application/organization/ApplyOrganizationEventService';
import { CatalogOrganizationAuditEventFactoryAdapter } from './adapters/outbound/audit/CatalogOrganizationAuditEventFactoryAdapter';
import type { OrganizationAuditEventFactoryPort } from './application/ports/OrganizationAuditEventFactoryPort';
import type { OrganizationDirectoryPort } from './application/ports/OrganizationDirectoryPort';
import { ReadPermissionCatalogsService } from './application/authorization/ReadPermissionCatalogsService';
import { ManageUserStatusService } from './application/identities/ManageUserStatusService';
import { CatalogPlatformOperatorBindingAuditEventFactoryAdapter } from './adapters/outbound/audit/CatalogPlatformOperatorBindingAuditEventFactoryAdapter';
import type { PlatformOperatorBindingAuditEventFactoryPort } from './application/ports/PlatformOperatorBindingAuditEventFactoryPort';
import { SetMembershipStatusService } from './application/memberships/SetMembershipStatusService';
import { SetMembershipDisplayLabelService } from './application/memberships/SetMembershipDisplayLabelService';
import { CreateCustomerMembershipService } from './application/memberships/CreateCustomerMembershipService';
import { CreateTenantMembershipService } from './application/memberships/CreateTenantMembershipService';
import { CreateMachinePrincipalService } from './application/machines/CreateMachinePrincipalService';
import { AddMachineClientBindingService } from './application/machines/AddMachineClientBindingService';
import { RetireMachineClientBindingService } from './application/machines/RetireMachineClientBindingService';
import { RetireMachinePrincipalService } from './application/machines/RetireMachinePrincipalService';
import { ReadMachinePrincipalsService } from './application/machines/ReadMachinePrincipalsService';
import { OperatorMachinePrincipalController } from './adapters/inbound/http/OperatorMachinePrincipalController';
import { OperatorAuthenticationConfigurationController } from './adapters/inbound/http/OperatorAuthenticationConfigurationController';
import { OperatorProvisioningController } from './adapters/inbound/http/OperatorProvisioningController';
import { ProvisionUserByOperatorService } from './application/identities/ProvisionUserByOperatorService';
import { CreateCustomerMembershipByOperatorService } from './application/memberships/CreateCustomerMembershipByOperatorService';
import { CreateTenantMembershipByOperatorService } from './application/memberships/CreateTenantMembershipByOperatorService';
import { ResolveMachinePrincipalService } from './application/machines/ResolveMachinePrincipalService';
import { AuthenticateMachineClientCredentialsService } from './application/machines/AuthenticateMachineClientCredentialsService';
import { IssueMachineAccessTokenService } from './application/machines/IssueMachineAccessTokenService';
import {
    RecordMachineTokenIssuanceDenialService,
    type MachineTokenIssuanceDenialRecorderPort,
} from './application/machines/RecordMachineTokenIssuanceDenialService';
import { AuthenticateMachineAccessTokenService } from './application/machines/AuthenticateMachineAccessTokenService';
import { RevokeCustomerSessionService } from './application/sessions/RevokeCustomerSessionService';
import { LogoutCustomerSessionService } from './application/sessions/LogoutCustomerSessionService';
import { RotateCustomerSessionRefreshCredentialService } from './application/sessions/RotateCustomerSessionRefreshCredentialService';
import { AuthenticateCustomerAccessTokenService } from './application/authentication/AuthenticateCustomerAccessTokenService';
import { AuthenticateOperatorAccessTokenService } from './application/operator-sessions/AuthenticateOperatorAccessTokenService';
import { CreateOperatorSessionService } from './application/operator-sessions/CreateOperatorSessionService';
import { LogoutOperatorSessionService } from './application/operator-sessions/LogoutOperatorSessionService';
import { RefreshOperatorSessionService } from './application/operator-sessions/RefreshOperatorSessionService';
import { CatalogOperatorSessionAuditEventFactoryAdapter } from './adapters/outbound/audit/CatalogOperatorSessionAuditEventFactoryAdapter';
import type { OperatorAccessTokenPort, OperatorAccessTokenVerifierPort } from './application/ports/OperatorAccessTokenPort';
import type { OperatorSessionAuditEventFactoryPort } from './application/ports/OperatorSessionAuditEventFactoryPort';
import { ListCustomerRolesService } from './application/authorization/ListCustomerRolesService';
import { ListMembershipsService } from './application/authorization/ListMembershipsService';
import { ReadCustomerRoleService } from './application/authorization/ReadCustomerRoleService';
import { ListRoleAssignmentsService } from './application/authorization/ListRoleAssignmentsService';
import { RefreshCustomerSessionService } from './application/sessions/RefreshCustomerSessionService';
import { SwitchCustomerSessionService } from './application/sessions/SwitchCustomerSessionService';
import { SystemClockAdapter } from './adapters/outbound/clock/SystemClockAdapter';
import { DefaultConfigAdapter } from './adapters/outbound/config/DefaultConfigAdapter';
import {
    configuredMachineSigner,
    configuredMachineVerifier,
    configuredOperatorSigner,
    configuredOperatorVerifier,
    configuredSigner,
    configuredPublicKeySet,
    configuredVerifier,
    createAccessTokenRuntime,
    LocalCustomerAccessTokenRuntimeConfigurationAdapter,
    readCustomerAccessTokenRuntimeConfiguration,
} from './adapters/outbound/config/CustomerAccessTokenRuntimeConfiguration';
import { CustomerAccessTokenRuntimeConfigurationSignalHandler } from './adapters/outbound/config/CustomerAccessTokenRuntimeConfigurationSignalHandler';
import { OpenTelemetryAuditWriteMetricsAdapter } from './adapters/outbound/metrics/OpenTelemetryAuditWriteMetricsAdapter';
import { readOpenTelemetryMetricsConfiguration } from './adapters/outbound/metrics/OpenTelemetryMetricsConfiguration';
import {
    OpenTelemetryMetricsBinding,
    OpenTelemetryMetricsRuntime,
} from './adapters/outbound/metrics/OpenTelemetryMetricsRuntime';
import { LocalLoggingOutboxPublisherAdapter } from './adapters/outbound/fake/LocalLoggingOutboxPublisherAdapter';
import { FAKE_ORGANIZATION_SNAPSHOT_REVISION, FakeOrganizationAdapter } from './adapters/outbound/fake/FakeOrganizationAdapter';
import { readOrganizationFakeBootstrapConfiguration } from './adapters/outbound/config/OrganizationFakeBootstrapConfiguration';
import { OrganizationFakeSnapshotStartup } from './adapters/outbound/startup/OrganizationFakeSnapshotStartup';
import { readGrpcServerConfiguration } from './adapters/outbound/config/GrpcServerConfiguration';
import { GrpcCoordinationIdMetadataAdapter } from './adapters/inbound/grpc/GrpcCoordinationIdMetadataAdapter';
import { IamAuthorizationGrpcServer } from './adapters/inbound/grpc/IamAuthorizationGrpcServer';
import { IamAuthorizationHandlers } from './adapters/inbound/grpc/IamAuthorizationHandlers';
import { PinnedFingerprintBcCallerIdentityResolver } from './adapters/inbound/grpc/PinnedFingerprintBcCallerIdentityResolver';
import { ResyncOrganizationProjectionService } from './application/organization/ResyncOrganizationProjectionService';
import { FakeOrganizationSnapshotSourceAdapter } from './adapters/outbound/fake/FakeOrganizationSnapshotSourceAdapter';
import { SqliteApplicationRuntime } from './adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteMachineTokenScopePolicyAdapter } from './adapters/outbound/sqlite/SqliteMachineTokenScopePolicyAdapter';
import { InMemoryOidcLoginTransactionAdapter } from './adapters/outbound/oidc/InMemoryOidcLoginTransactionAdapter';
import { KeycloakAuthenticationEvidenceAdapter } from './adapters/outbound/oidc/KeycloakAuthenticationEvidenceAdapter';
import { KeycloakAuthorizationCodeExchangeAdapter } from './adapters/outbound/oidc/KeycloakAuthorizationCodeExchangeAdapter';
import { readKeycloakBootstrapConfiguration } from './adapters/outbound/config/KeycloakBootstrapConfiguration';
import {
    assertHumanLoginRedirectMatchesHttpConfiguration,
    readHumanHttpConfiguration,
    type HumanHttpConfiguration,
} from './adapters/outbound/config/HumanHttpConfiguration';
import { ListCustomerSelectionOptionsService } from './application/customer-selection/ListCustomerSelectionOptionsService';
import { CancelCustomerSelectionContextService } from './application/customer-selection/CancelCustomerSelectionContextService';
import { HumanLoginController } from './adapters/inbound/http/HumanLoginController';
import { OperatorAuthController } from './adapters/inbound/http/OperatorAuthController';
import { AdminMembershipsController } from './adapters/inbound/http/AdminMembershipsController';
import { AdminRolesController } from './adapters/inbound/http/AdminRolesController';
import { OperatorController } from './adapters/inbound/http/OperatorController';
import { OperatorReadController } from './adapters/inbound/http/OperatorReadController';
import { OperatorRoleController } from './adapters/inbound/http/OperatorRoleController';
import { AuthorizePlatformOperatorService } from './application/authorization/AuthorizePlatformOperatorService';
import { CustomerSelectionController } from './adapters/inbound/http/CustomerSelectionController';
import { CustomerSessionController } from './adapters/inbound/http/CustomerSessionController';
import { readKeycloakHumanLoginConfiguration } from './adapters/outbound/config/KeycloakHumanLoginConfiguration';
import {
    assertOperatorLoginRedirectMatchesHttpConfiguration,
    readKeycloakOperatorLoginConfiguration,
} from './adapters/outbound/config/KeycloakOperatorLoginConfiguration';
import {
    CompleteKeycloakOperatorLoginFlowService,
    type CompleteKeycloakOperatorLoginFlowCommand,
    type KeycloakOperatorLoginFlowPort,
} from './application/operator-sessions/CompleteKeycloakOperatorLoginFlowService';
import { readKeycloakMachineClientCredentialsConfiguration } from './adapters/outbound/config/KeycloakMachineClientCredentialsConfiguration';
import { readKeycloakAccountStatusSyncConfiguration } from './adapters/outbound/config/KeycloakAccountStatusSyncConfiguration';
import { KeycloakAccountStatusReaderAdapter } from './adapters/outbound/oidc/KeycloakAccountStatusReaderAdapter';
import { ProviderAccountStatusSynchronizationScheduler } from './adapters/outbound/scheduling/ProviderAccountStatusSynchronizationScheduler';
import { SynchronizeProviderAccountStatusService } from './application/maintenance/SynchronizeProviderAccountStatusService';
import { KeycloakMachineClientCredentialsAuthenticatorAdapter } from './adapters/outbound/oidc/KeycloakMachineClientCredentialsAuthenticatorAdapter';
import { COMMON_DI_TOKENS, IAM_DI_TOKENS } from './application/ports/di/tokens';
import { HealthController } from './health/HealthController';
import { JwksController } from './adapters/inbound/http/JwksController';
import { MachineTokenController } from './adapters/inbound/http/MachineTokenController';
import { KeycloakBootstrapController } from './adapters/inbound/http/KeycloakBootstrapController';
import { BootstrapFirstPlatformOperatorService } from './application/bootstrap/BootstrapFirstPlatformOperatorService';
import { CompleteKeycloakAuthorizationCallbackService } from './application/authentication/CompleteKeycloakAuthorizationCallbackService';
import { KeycloakBootstrapFlow } from './application/authentication/KeycloakBootstrapFlow';
import type { KeycloakBootstrapFlowPort } from './application/authentication/KeycloakBootstrapFlowPort';
import { RecordOperatorLoginRefusalService } from './application/operator-sessions/RecordOperatorLoginRefusalService';
import { RecordCustomerLoginRefusalService } from './application/authentication/RecordCustomerLoginRefusalService';
import { CompleteKeycloakHumanLoginCallbackService } from './application/authentication/CompleteKeycloakHumanLoginCallbackService';
import { CompleteKeycloakHumanLoginFlowService } from './application/authentication/CompleteKeycloakHumanLoginFlowService';
import type { CompleteKeycloakHumanLoginFlowCommand } from './application/authentication/CompleteKeycloakHumanLoginFlowService';
import type { KeycloakHumanLoginFlowPort } from './application/authentication/KeycloakHumanLoginFlowPort';
import { StartKeycloakAuthorizationService } from './application/authentication/StartKeycloakAuthorizationService';
import { ResolveExistingUserForLoginService } from './application/identities/ResolveExistingUserForLoginService';
import { CreateCustomerSelectionContextService } from './application/customer-selection/CreateCustomerSelectionContextService';
import { ConfirmCustomerSelectionService } from './application/customer-selection/ConfirmCustomerSelectionService';
import { ReloadCustomerAccessTokenRuntimeConfigurationService } from './application/configuration/ReloadCustomerAccessTokenRuntimeConfigurationService';
import { CUSTOMER_SELECTION_CONTEXT_MAX_TTL_MS } from './application/ports/CustomerSelectionRepositoryPort';
import { AuditRetentionCleanupService } from './application/maintenance/AuditRetentionCleanupService';
import { SessionRetentionCleanupService } from './application/maintenance/SessionRetentionCleanupService';
import type { SessionRetentionMaintenancePort } from './application/ports/SessionRetentionMaintenancePort';
import { SessionRetentionCleanupScheduler } from './adapters/outbound/scheduling/SessionRetentionCleanupScheduler';
import { readSessionCleanupConfiguration } from './adapters/outbound/config/SessionCleanupConfiguration';
import { readAuditCleanupConfiguration } from './adapters/outbound/config/AuditCleanupConfiguration';
import { AuditRetentionCleanupScheduler } from './adapters/outbound/scheduling/AuditRetentionCleanupScheduler';
import { MaintenanceLease } from './application/maintenance/MaintenanceLease';
import type { MaintenanceLeasePort } from './application/ports/MaintenanceLeasePort';
import type { AuditRetentionMaintenancePort } from './application/ports/AuditRetentionMaintenancePort';
import type { AuditWriteMetricsPort } from './application/ports/AuditWriteMetricsPort';
import type { ClockPort } from './application/ports/ClockPort';
import type { CustomerConfigPort } from './application/ports/CustomerConfigPort';
import type { DurationParserPort } from './application/ports/DurationParserPort';
import { resolveSessionCleanupRetentionMs } from './application/configuration/DurationConfiguration';
import type { OutboxMetricsPort } from './application/ports/OutboxMetricsPort';
import type { IamUnitOfWorkPort } from './application/ports/IamTransactionPort';
import type { UserIdentityAuditEventFactoryPort } from './application/ports/UserIdentityAuditEventFactoryPort';
import type { MembershipAuditEventFactoryPort } from './application/ports/MembershipAuditEventFactoryPort';
import type { CustomerSessionAuditEventFactoryPort } from './application/ports/CustomerSessionAuditEventFactoryPort';
import type { MachinePrincipalAuditEventFactoryPort } from './application/ports/MachinePrincipalAuditEventFactoryPort';
import type { UuidV7Port } from './application/ports/UuidV7Port';
import type { RefreshCredentialPort } from './application/ports/RefreshCredentialPort';
import type { CustomerAccessTokenPort, CustomerAccessTokenVerifierPort } from './application/ports/CustomerAccessTokenPort';
import type { CustomerAccessTokenRuntimeConfigurationPort } from './application/ports/CustomerAccessTokenRuntimeConfigurationPort';
import type { AuditFailureLoggerPort } from './application/ports/AuditFailureLoggerPort';
import type { MachineClientCredentialsAuthenticatorPort } from './application/ports/MachineClientCredentialsAuthenticatorPort';
import type { MachineAccessTokenSignerPort, MachineAccessTokenVerifierPort } from './application/ports/MachineAccessTokenPort';
import type { MachineTokenScopePolicyPort } from './application/ports/MachineTokenScopePolicyPort';
import type { PermissionCatalogAuditEventFactoryPort } from './application/ports/PermissionCatalogAuditEventFactoryPort';

const DEFAULT_SQLITE_DATABASE_PATH = '/var/lib/iam/iam.sqlite';
const LOCAL_OUTBOX_PUBLISHER_PROVIDERS =
    process.env.NODE_ENV === 'production'
        ? []
        : [{ provide: IAM_DI_TOKENS.OUTBOX_PUBLISHER, useClass: LocalLoggingOutboxPublisherAdapter }];

const KEYCLOAK_BOOTSTRAP_FLOW_PROVIDER = {
    provide: IAM_DI_TOKENS.KEYCLOAK_BOOTSTRAP_FLOW,
    inject: [
        IAM_DI_TOKENS.SQLITE_RUNTIME,
        COMMON_DI_TOKENS.CLOCK,
        COMMON_DI_TOKENS.UUID_V7,
        IAM_DI_TOKENS.USER_IDENTITY_AUDIT_EVENTS,
    ],
    useFactory: (
        unitOfWork: IamUnitOfWorkPort,
        clock: ClockPort,
        uuidV7: UuidV7Port,
        identityAuditEvents: UserIdentityAuditEventFactoryPort
    ): KeycloakBootstrapFlowPort => {
        const configuration = readKeycloakBootstrapConfiguration();

        if (configuration === undefined) {
            return new KeycloakBootstrapFlow();
        }

        const transactions = new InMemoryOidcLoginTransactionAdapter(128);
        const startService = new StartKeycloakAuthorizationService(
            {
                connectionId: configuration.connectionId,
                issuer: configuration.issuer,
                clientId: configuration.clientId,
                authorizationEndpoint: configuration.authorizationEndpoint,
                redirectUri: configuration.redirectUri,
                allowInsecureLocalhost: configuration.allowInsecureLocalhost,
            },
            transactions,
            clock
        );
        const codeExchange = new KeycloakAuthorizationCodeExchangeAdapter({
            issuer: configuration.issuer,
            tokenEndpoint: configuration.tokenEndpoint,
            clientId: configuration.clientId,
            clientSecret: configuration.clientSecret,
            redirectUri: configuration.redirectUri,
            allowInsecureLocalhost: configuration.allowInsecureLocalhost,
        });
        const authenticationEvidence = new KeycloakAuthenticationEvidenceAdapter({
            issuer: configuration.issuer,
            clientId: configuration.clientId,
            jwksUri: configuration.jwksUri,
            allowInsecureLocalhost: configuration.allowInsecureLocalhost,
        });
        const bootstrap = new BootstrapFirstPlatformOperatorService(
            unitOfWork,
            clock,
            uuidV7,
            identityAuditEvents,
            new CatalogPlatformOperatorBootstrapAuditEventFactoryAdapter(uuidV7),
            configuration.clockUncertaintyMs
        );
        const callbackService = new CompleteKeycloakAuthorizationCallbackService(
            {
                issuer: configuration.issuer,
                clientId: configuration.clientId,
                redirectUri: configuration.redirectUri,
                expectedSubject: configuration.expectedSubject,
            },
            transactions,
            codeExchange,
            authenticationEvidence,
            bootstrap,
            clock
        );

        return new KeycloakBootstrapFlow(startService, callbackService);
    },
};

const KEYCLOAK_HUMAN_LOGIN_FLOW_PROVIDER = {
    provide: IAM_DI_TOKENS.KEYCLOAK_HUMAN_LOGIN_FLOW,
    inject: [
        IAM_DI_TOKENS.SQLITE_RUNTIME,
        COMMON_DI_TOKENS.CLOCK,
        COMMON_DI_TOKENS.UUID_V7,
        IAM_DI_TOKENS.CUSTOMER_SELECTION_CONFIRMER,
    ],
    useFactory: (
        unitOfWork: IamUnitOfWorkPort,
        clock: ClockPort,
        uuidV7: UuidV7Port,
        confirmation: ConfirmCustomerSelectionService | null
    ): KeycloakHumanLoginFlowPort | null => {
        const configuration = readKeycloakHumanLoginConfiguration();

        if (configuration === undefined || confirmation === null) {
            return null;
        }

        const selectionCredentials = new NodeSelectionCredentialAdapter();
        const selectionAuditEvents = new CatalogCustomerSelectionAuditEventFactoryAdapter(uuidV7);
        const transactions = new InMemoryOidcLoginTransactionAdapter(128);
        const authorization = new StartKeycloakAuthorizationService(
            {
                connectionId: configuration.connectionId,
                issuer: configuration.issuer,
                clientId: configuration.clientId,
                authorizationEndpoint: configuration.authorizationEndpoint,
                redirectUri: configuration.redirectUri,
                allowInsecureLocalhost: configuration.allowInsecureLocalhost,
            },
            transactions,
            clock
        );
        const codeExchange = new KeycloakAuthorizationCodeExchangeAdapter({
            issuer: configuration.issuer,
            tokenEndpoint: configuration.tokenEndpoint,
            clientId: configuration.clientId,
            clientSecret: configuration.clientSecret,
            redirectUri: configuration.redirectUri,
            allowInsecureLocalhost: configuration.allowInsecureLocalhost,
        });
        const authenticationEvidence = new KeycloakAuthenticationEvidenceAdapter({
            issuer: configuration.issuer,
            clientId: configuration.clientId,
            jwksUri: configuration.jwksUri,
            allowInsecureLocalhost: configuration.allowInsecureLocalhost,
        });
        const resolveExistingUser = new ResolveExistingUserForLoginService(unitOfWork);
        const callback = new CompleteKeycloakHumanLoginCallbackService(
            {
                connectionId: configuration.connectionId,
                issuer: configuration.issuer,
                clientId: configuration.clientId,
                redirectUri: configuration.redirectUri,
                clockUncertaintyMs: configuration.clockUncertaintyMs,
            },
            transactions,
            codeExchange,
            authenticationEvidence,
            resolveExistingUser,
            clock,
            new RecordCustomerLoginRefusalService(unitOfWork, clock, selectionAuditEvents)
        );
        const selectionContext = new CreateCustomerSelectionContextService(
            unitOfWork,
            selectionCredentials,
            uuidV7,
            clock,
            selectionAuditEvents,
            CUSTOMER_SELECTION_CONTEXT_MAX_TTL_MS,
            configuration.clockUncertaintyMs
        );
        const flow = new CompleteKeycloakHumanLoginFlowService(callback, selectionContext, confirmation);

        return Object.freeze({
            startAuthorization: () => authorization.execute(),
            completeLogin: (command: CompleteKeycloakHumanLoginFlowCommand) => flow.execute(command),
        });
    },
};

const KEYCLOAK_OPERATOR_LOGIN_FLOW_PROVIDER = {
    provide: IAM_DI_TOKENS.KEYCLOAK_OPERATOR_LOGIN_FLOW,
    inject: [
        IAM_DI_TOKENS.SQLITE_RUNTIME,
        COMMON_DI_TOKENS.CLOCK,
        IAM_DI_TOKENS.OPERATOR_SESSION_CREATOR,
        IAM_DI_TOKENS.HUMAN_HTTP_CONFIGURATION,
        IAM_DI_TOKENS.OPERATOR_SESSION_AUDIT_EVENTS,
    ],
    useFactory: (
        unitOfWork: IamUnitOfWorkPort,
        clock: ClockPort,
        sessions: CreateOperatorSessionService | null,
        httpConfiguration: HumanHttpConfiguration | null,
        operatorSessionAuditEvents: OperatorSessionAuditEventFactoryPort
    ): KeycloakOperatorLoginFlowPort | null => {
        const configuration = readKeycloakOperatorLoginConfiguration();

        if (configuration === undefined) {
            return null;
        }

        const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

        // Fail at startup rather than expose a login that can never create a session or redirect back.
        if (sessions === null || humanLoginConfiguration === undefined || httpConfiguration === null) {
            throw new Error(
                'Configured Keycloak operator login requires the operator token signer, the Keycloak human-login provider clock bound and the human HTTP transport.'
            );
        }

        const transactions = new InMemoryOidcLoginTransactionAdapter(128);
        const authorization = new StartKeycloakAuthorizationService(
            {
                connectionId: configuration.connectionId,
                issuer: configuration.issuer,
                clientId: configuration.clientId,
                authorizationEndpoint: configuration.authorizationEndpoint,
                redirectUri: configuration.redirectUri,
                allowInsecureLocalhost: configuration.allowInsecureLocalhost,
            },
            transactions,
            clock
        );
        const callback = new CompleteKeycloakHumanLoginCallbackService(
            {
                connectionId: configuration.connectionId,
                issuer: configuration.issuer,
                clientId: configuration.clientId,
                redirectUri: configuration.redirectUri,
                clockUncertaintyMs: humanLoginConfiguration.clockUncertaintyMs,
            },
            transactions,
            new KeycloakAuthorizationCodeExchangeAdapter({
                issuer: configuration.issuer,
                tokenEndpoint: configuration.tokenEndpoint,
                clientId: configuration.clientId,
                clientSecret: configuration.clientSecret,
                redirectUri: configuration.redirectUri,
                allowInsecureLocalhost: configuration.allowInsecureLocalhost,
            }),
            new KeycloakAuthenticationEvidenceAdapter({
                issuer: configuration.issuer,
                clientId: configuration.clientId,
                jwksUri: configuration.jwksUri,
                allowInsecureLocalhost: configuration.allowInsecureLocalhost,
            }),
            new ResolveExistingUserForLoginService(unitOfWork),
            clock,
            new RecordOperatorLoginRefusalService(unitOfWork, clock, operatorSessionAuditEvents)
        );
        const flow = new CompleteKeycloakOperatorLoginFlowService(callback, sessions);

        return Object.freeze({
            startAuthorization: () => authorization.execute(),
            completeLogin: (command: CompleteKeycloakOperatorLoginFlowCommand) => flow.execute(command),
        });
    },
};

const OPERATOR_LOGIN_SIGNED_IN_PATH_PROVIDER = {
    provide: IAM_DI_TOKENS.OPERATOR_LOGIN_SIGNED_IN_PATH,
    useFactory: (): string | null => readKeycloakOperatorLoginConfiguration()?.signedInPath ?? null,
};

const CUSTOMER_SELECTION_CONFIRMER_PROVIDER = {
    provide: IAM_DI_TOKENS.CUSTOMER_SELECTION_CONFIRMER,
    inject: [
        IAM_DI_TOKENS.SQLITE_RUNTIME,
        COMMON_DI_TOKENS.CLOCK,
        COMMON_DI_TOKENS.UUID_V7,
        COMMON_DI_TOKENS.DURATION_PARSER,
        IAM_DI_TOKENS.CUSTOMER_CONFIG,
        COMMON_DI_TOKENS.REFRESH_CREDENTIALS,
        IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_SIGNER,
        IAM_DI_TOKENS.CUSTOMER_SESSION_AUDIT_EVENTS,
    ],
    useFactory: (
        unitOfWork: IamUnitOfWorkPort,
        clock: ClockPort,
        uuidV7: UuidV7Port,
        durationParser: DurationParserPort,
        customerConfig: CustomerConfigPort,
        refreshCredentials: RefreshCredentialPort,
        accessTokens: CustomerAccessTokenPort | null,
        sessionAuditEvents: CustomerSessionAuditEventFactoryPort
    ): ConfirmCustomerSelectionService | null => {
        const configuration = readKeycloakHumanLoginConfiguration();

        if (configuration === undefined) {
            return null;
        }

        if (accessTokens === null) {
            throw new Error('Configured Keycloak human login requires the IAM access-token signer.');
        }

        return new ConfirmCustomerSelectionService(
            unitOfWork,
            new NodeSelectionCredentialAdapter(),
            refreshCredentials,
            customerConfig,
            durationParser,
            accessTokens,
            clock,
            uuidV7,
            new CatalogCustomerSelectionAuditEventFactoryAdapter(uuidV7),
            sessionAuditEvents,
            configuration.clockUncertaintyMs
        );
    },
};

const CUSTOMER_SELECTION_LISTER_PROVIDER = {
    provide: IAM_DI_TOKENS.CUSTOMER_SELECTION_LISTER,
    inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, COMMON_DI_TOKENS.UUID_V7],
    useFactory: (
        unitOfWork: IamUnitOfWorkPort,
        clock: ClockPort,
        uuidV7: UuidV7Port
    ): ListCustomerSelectionOptionsService | null => {
        const configuration = readKeycloakHumanLoginConfiguration();

        return configuration === undefined
            ? null
            : new ListCustomerSelectionOptionsService(
                  unitOfWork,
                  new NodeSelectionCredentialAdapter(),
                  clock,
                  new CatalogCustomerSelectionAuditEventFactoryAdapter(uuidV7),
                  configuration.clockUncertaintyMs
              );
    },
};

const CUSTOMER_SELECTION_CANCELLER_PROVIDER = {
    provide: IAM_DI_TOKENS.CUSTOMER_SELECTION_CANCELLER,
    inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, COMMON_DI_TOKENS.UUID_V7],
    useFactory: (
        unitOfWork: IamUnitOfWorkPort,
        clock: ClockPort,
        uuidV7: UuidV7Port
    ): CancelCustomerSelectionContextService | null =>
        readKeycloakHumanLoginConfiguration() === undefined
            ? null
            : new CancelCustomerSelectionContextService(
                  unitOfWork,
                  new NodeSelectionCredentialAdapter(),
                  clock,
                  new CatalogCustomerSelectionAuditEventFactoryAdapter(uuidV7)
              ),
};

const HUMAN_HTTP_CONFIGURATION_PROVIDER = {
    provide: IAM_DI_TOKENS.HUMAN_HTTP_CONFIGURATION,
    useFactory: (): HumanHttpConfiguration | null => {
        const configuration = readHumanHttpConfiguration();

        if (configuration === undefined) {
            return null;
        }

        const humanLogin = readKeycloakHumanLoginConfiguration();

        // Fail at startup rather than let every login redirect to a callback this origin does not serve.
        if (humanLogin !== undefined) {
            assertHumanLoginRedirectMatchesHttpConfiguration(configuration, humanLogin.redirectUri);
        }

        const operatorLogin = readKeycloakOperatorLoginConfiguration();

        if (operatorLogin !== undefined) {
            assertOperatorLoginRedirectMatchesHttpConfiguration(configuration, operatorLogin.redirectUri);
        }

        return configuration;
    },
};

const KEYCLOAK_MACHINE_CREDENTIALS_AUTHENTICATOR_PROVIDER = {
    provide: IAM_DI_TOKENS.MACHINE_CLIENT_CREDENTIALS_AUTHENTICATOR,
    useFactory: (): MachineClientCredentialsAuthenticatorPort | null => {
        const configuration = readKeycloakMachineClientCredentialsConfiguration();

        return configuration === undefined
            ? null
            : new KeycloakMachineClientCredentialsAuthenticatorAdapter(configuration);
    },
};

const MACHINE_CLIENT_CREDENTIALS_FLOW_PROVIDER = {
    provide: IAM_DI_TOKENS.MACHINE_CLIENT_CREDENTIALS_FLOW,
    inject: [IAM_DI_TOKENS.MACHINE_CLIENT_CREDENTIALS_AUTHENTICATOR, ResolveMachinePrincipalService],
    useFactory: (
        authenticator: MachineClientCredentialsAuthenticatorPort | null,
        machinePrincipalResolver: ResolveMachinePrincipalService
    ): AuthenticateMachineClientCredentialsService | null =>
        authenticator === null
            ? null
            : new AuthenticateMachineClientCredentialsService(authenticator, machinePrincipalResolver),
};

const MACHINE_TOKEN_DENIAL_RECORDER_PROVIDER = {
    provide: IAM_DI_TOKENS.MACHINE_TOKEN_DENIAL_RECORDER,
    inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, IAM_DI_TOKENS.MACHINE_PRINCIPAL_AUDIT_EVENTS],
    useFactory: (
        unitOfWork: IamUnitOfWorkPort,
        clock: ClockPort,
        auditEvents: MachinePrincipalAuditEventFactoryPort
    ): MachineTokenIssuanceDenialRecorderPort =>
        new RecordMachineTokenIssuanceDenialService(unitOfWork, clock, auditEvents),
};

const MACHINE_TOKEN_ISSUANCE_RECORDER_PROVIDER = {
    provide: IAM_DI_TOKENS.MACHINE_TOKEN_ISSUANCE_RECORDER,
    inject: [
        IAM_DI_TOKENS.SQLITE_RUNTIME,
        COMMON_DI_TOKENS.CLOCK,
        IAM_DI_TOKENS.MACHINE_PRINCIPAL_AUDIT_EVENTS,
        IAM_DI_TOKENS.AUDIT_SAMPLING_LOGGER,
    ],
    useFactory: (
        unitOfWork: IamUnitOfWorkPort,
        clock: ClockPort,
        auditEvents: MachinePrincipalAuditEventFactoryPort,
        samplingLogger: AuditSamplingLoggerPort
    ): MachineTokenIssuanceRecorderPort =>
        new RecordMachineTokenIssuanceService(unitOfWork, clock, auditEvents, samplingLogger),
};

// One shared recorder (and sampler) for the human and the machine authorizers; both answer from the HTTP guards.
const AUTHORIZATION_DECISION_DENIAL_RECORDER_PROVIDER = {
    provide: IAM_DI_TOKENS.AUTHORIZATION_DECISION_DENIAL_RECORDER,
    inject: [
        IAM_DI_TOKENS.SQLITE_RUNTIME,
        COMMON_DI_TOKENS.CLOCK,
        IAM_DI_TOKENS.AUTHORIZATION_DECISION_AUDIT_EVENTS,
        IAM_DI_TOKENS.AUDIT_SAMPLING_LOGGER,
    ],
    useFactory: (
        unitOfWork: IamUnitOfWorkPort,
        clock: ClockPort,
        auditEvents: AuthorizationDecisionAuditEventFactoryPort,
        samplingLogger: AuditSamplingLoggerPort
    ): AuthorizationDecisionDenialRecorderPort =>
        new RecordAuthorizationDecisionDenialService(unitOfWork, clock, auditEvents, 'http', samplingLogger),
};

const MACHINE_TOKEN_ISSUANCE_FLOW_PROVIDER = {
    provide: IAM_DI_TOKENS.MACHINE_TOKEN_ISSUANCE_FLOW,
    inject: [
        IAM_DI_TOKENS.MACHINE_CLIENT_CREDENTIALS_FLOW,
        IAM_DI_TOKENS.MACHINE_TOKEN_SCOPE_POLICY,
        IAM_DI_TOKENS.MACHINE_ACCESS_TOKEN_SIGNER,
        COMMON_DI_TOKENS.CLOCK,
        COMMON_DI_TOKENS.UUID_V7,
        IAM_DI_TOKENS.MACHINE_TOKEN_DENIAL_RECORDER,
        IAM_DI_TOKENS.MACHINE_TOKEN_ISSUANCE_RECORDER,
    ],
    useFactory: (
        authenticateClient: AuthenticateMachineClientCredentialsService | null,
        scopePolicy: MachineTokenScopePolicyPort | null,
        accessTokens: MachineAccessTokenSignerPort | null,
        clock: ClockPort,
        uuidV7: UuidV7Port,
        denials: MachineTokenIssuanceDenialRecorderPort,
        issuances: MachineTokenIssuanceRecorderPort
    ): IssueMachineAccessTokenService | null =>
        authenticateClient === null || scopePolicy === null || accessTokens === null
            ? null
            : new IssueMachineAccessTokenService(
                  authenticateClient,
                  scopePolicy,
                  accessTokens,
                  clock,
                  uuidV7,
                  denials,
                  issuances
              ),
};

const MACHINE_ACCESS_TOKEN_AUTHENTICATOR_PROVIDER = {
    provide: IAM_DI_TOKENS.MACHINE_ACCESS_TOKEN_AUTHENTICATOR,
    inject: [IAM_DI_TOKENS.MACHINE_ACCESS_TOKEN_VERIFIER, IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK],
    useFactory: (
        accessTokens: MachineAccessTokenVerifierPort | null,
        unitOfWork: IamUnitOfWorkPort,
        clock: ClockPort
    ): AuthenticateMachineAccessTokenService | null =>
        accessTokens === null ? null : new AuthenticateMachineAccessTokenService(accessTokens, unitOfWork, clock),
};

const MACHINE_OPERATION_AUTHORIZER_PROVIDER = {
    provide: IAM_DI_TOKENS.MACHINE_OPERATION_AUTHORIZER,
    inject: [
        IAM_DI_TOKENS.MACHINE_ACCESS_TOKEN_VERIFIER,
        IAM_DI_TOKENS.SQLITE_RUNTIME,
        COMMON_DI_TOKENS.CLOCK,
        IAM_DI_TOKENS.AUTHORIZATION_DECISION_DENIAL_RECORDER,
    ],
    useFactory: (
        accessTokens: MachineAccessTokenVerifierPort | null,
        unitOfWork: IamUnitOfWorkPort,
        clock: ClockPort,
        denials: AuthorizationDecisionDenialRecorderPort
    ): AuthorizeMachineOperationService | null =>
        accessTokens === null ? null : new AuthorizeMachineOperationService(accessTokens, unitOfWork, clock, denials),
};

const readSqliteDatabasePath = (): string => {
    const configuredPath = process.env.IAM_DATABASE_PATH;

    if (configuredPath === undefined) {
        return DEFAULT_SQLITE_DATABASE_PATH;
    }

    if (configuredPath.trim().length === 0) {
        throw new Error('IAM_DATABASE_PATH must not be empty.');
    }

    return configuredPath;
};

@Module({
    controllers: [
        HealthController,
        JwksController,
        MachineTokenController,
        KeycloakBootstrapController,
        HumanLoginController,
        CustomerSelectionController,
        CustomerSessionController,
        AdminRolesController,
        AdminMembershipsController,
        OperatorController,
        OperatorRoleController,
        OperatorMachinePrincipalController,
        OperatorProvisioningController,
        OperatorAuthenticationConfigurationController,
        OperatorReadController,
        OperatorAuthController,
    ],
    providers: [
        { provide: COMMON_DI_TOKENS.CLOCK, useClass: SystemClockAdapter },
        { provide: COMMON_DI_TOKENS.DURATION_PARSER, useClass: Iso8601DurationParserAdapter },
        { provide: COMMON_DI_TOKENS.UUID_V7, useClass: NodeUuidV7Adapter },
        { provide: COMMON_DI_TOKENS.REFRESH_CREDENTIALS, useClass: NodeRefreshCredentialAdapter },
        { provide: IAM_DI_TOKENS.AUDIT_FAILURE_LOGGER, useClass: ConsoleAuditFailureLoggerAdapter },
        { provide: IAM_DI_TOKENS.AUDIT_SAMPLING_LOGGER, useClass: ConsoleAuditSamplingLoggerAdapter },
        {
            provide: IAM_DI_TOKENS.AUTHORIZATION_DECISION_AUDIT_EVENTS,
            inject: [COMMON_DI_TOKENS.UUID_V7],
            useFactory: (uuidV7: UuidV7Port) => new CatalogAuthorizationDecisionAuditEventFactoryAdapter(uuidV7),
        },
        {
            provide: IAM_DI_TOKENS.USER_IDENTITY_AUDIT_EVENTS,
            inject: [COMMON_DI_TOKENS.UUID_V7],
            useFactory: (uuidV7: UuidV7Port) =>
                new CatalogUserIdentityAuditEventFactoryAdapter(uuidV7),
        },
        {
            provide: IAM_DI_TOKENS.MEMBERSHIP_AUDIT_EVENTS,
            inject: [COMMON_DI_TOKENS.UUID_V7],
            useFactory: (uuidV7: UuidV7Port) =>
                new CatalogMembershipAuditEventFactoryAdapter(uuidV7),
        },
        {
            provide: IAM_DI_TOKENS.CUSTOMER_SESSION_AUDIT_EVENTS,
            inject: [COMMON_DI_TOKENS.UUID_V7],
            useFactory: (uuidV7: UuidV7Port) =>
                new CatalogCustomerSessionAuditEventFactoryAdapter(uuidV7),
        },
        {
            provide: IAM_DI_TOKENS.OPERATOR_SESSION_AUDIT_EVENTS,
            inject: [COMMON_DI_TOKENS.UUID_V7],
            useFactory: (uuidV7: UuidV7Port) => new CatalogOperatorSessionAuditEventFactoryAdapter(uuidV7),
        },
        {
            provide: IAM_DI_TOKENS.MACHINE_PRINCIPAL_AUDIT_EVENTS,
            inject: [COMMON_DI_TOKENS.UUID_V7],
            useFactory: (uuidV7: UuidV7Port) => new CatalogMachinePrincipalAuditEventFactoryAdapter(uuidV7),
        },
        {
            provide: IAM_DI_TOKENS.AUTHENTICATION_CONFIGURATION_AUDIT_EVENTS,
            inject: [COMMON_DI_TOKENS.UUID_V7],
            useFactory: (uuidV7: UuidV7Port) => new CatalogAuthenticationConfigurationAuditEventFactoryAdapter(uuidV7),
        },
        {
            provide: IAM_DI_TOKENS.PERMISSION_CATALOG_AUDIT_EVENTS,
            inject: [COMMON_DI_TOKENS.UUID_V7],
            useFactory: (uuidV7: UuidV7Port) => new CatalogPermissionCatalogAuditEventFactoryAdapter(uuidV7),
        },
        {
            provide: IAM_DI_TOKENS.PERMISSION_CATALOG_APPROVER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, IAM_DI_TOKENS.PERMISSION_CATALOG_AUDIT_EVENTS],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: PermissionCatalogAuditEventFactoryPort
            ) => {
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return humanLoginConfiguration === undefined
                    ? null
                    : new ApprovePermissionCatalogService(
                          unitOfWork,
                          clock,
                          auditEvents,
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.PERMISSION_CATALOG_REVOKER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, IAM_DI_TOKENS.PERMISSION_CATALOG_AUDIT_EVENTS],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: PermissionCatalogAuditEventFactoryPort
            ) => {
                // Same gate as import/approval: operator proof freshness depends on the configured provider clock bound.
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return humanLoginConfiguration === undefined
                    ? null
                    : new RevokePermissionCatalogApprovalService(
                          unitOfWork,
                          clock,
                          auditEvents,
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.PERMISSION_CATALOG_IMPORTER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, IAM_DI_TOKENS.PERMISSION_CATALOG_AUDIT_EVENTS],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: PermissionCatalogAuditEventFactoryPort
            ) => {
                // Same gate as approval: operator proof freshness depends on the configured provider clock bound.
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return humanLoginConfiguration === undefined
                    ? null
                    : new ImportPermissionCatalogService(
                          unitOfWork,
                          clock,
                          auditEvents,
                          new PreparePermissionCatalogImportService(new NodePermissionCatalogManifestDigestAdapter()),
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.ROLE_MANAGEMENT_AUDIT_EVENTS,
            inject: [COMMON_DI_TOKENS.UUID_V7],
            useFactory: (uuidV7: UuidV7Port) => new CatalogRoleManagementAuditEventFactoryAdapter(uuidV7),
        },
        {
            provide: IAM_DI_TOKENS.ROLE_MANAGER,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                COMMON_DI_TOKENS.UUID_V7,
                IAM_DI_TOKENS.ROLE_MANAGEMENT_AUDIT_EVENTS,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                uuidV7: UuidV7Port,
                auditEvents: RoleManagementAuditEventFactoryPort
            ) => {
                // Same gate as catalog administration: operator proof freshness needs the configured provider clock bound.
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return humanLoginConfiguration === undefined
                    ? null
                    : new ManageRolesService(
                          unitOfWork,
                          clock,
                          uuidV7,
                          auditEvents,
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.ROLE_PERMISSION_MANAGER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, IAM_DI_TOKENS.ROLE_MANAGEMENT_AUDIT_EVENTS],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: RoleManagementAuditEventFactoryPort
            ) => {
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return humanLoginConfiguration === undefined
                    ? null
                    : new ManageRolePermissionsService(
                          unitOfWork,
                          clock,
                          auditEvents,
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.ROLE_ASSIGNMENT_MANAGER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, IAM_DI_TOKENS.ROLE_MANAGEMENT_AUDIT_EVENTS],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: RoleManagementAuditEventFactoryPort
            ) => {
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return humanLoginConfiguration === undefined
                    ? null
                    : new ManageRoleAssignmentsService(
                          unitOfWork,
                          clock,
                          auditEvents,
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.USER_ROLE_ASSIGNER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, IAM_DI_TOKENS.ROLE_MANAGEMENT_AUDIT_EVENTS],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: RoleManagementAuditEventFactoryPort
            ): AssignUserRoleService => new AssignUserRoleService(unitOfWork, clock, auditEvents),
        },
        {
            provide: IAM_DI_TOKENS.USER_ROLE_ASSIGNMENT_REMOVER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, IAM_DI_TOKENS.ROLE_MANAGEMENT_AUDIT_EVENTS],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: RoleManagementAuditEventFactoryPort
            ): RemoveUserRoleAssignmentService => new RemoveUserRoleAssignmentService(unitOfWork, clock, auditEvents),
        },
        {
            provide: IAM_DI_TOKENS.ORGANIZATION_AUDIT_EVENTS,
            inject: [COMMON_DI_TOKENS.UUID_V7],
            useFactory: (uuidV7: UuidV7Port) => new CatalogOrganizationAuditEventFactoryAdapter(uuidV7),
        },
        {
            provide: IAM_DI_TOKENS.ORGANIZATION_EVENT_APPLIER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, IAM_DI_TOKENS.ORGANIZATION_AUDIT_EVENTS],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: OrganizationAuditEventFactoryPort
            ): ApplyOrganizationEventService => new ApplyOrganizationEventService(unitOfWork, clock, auditEvents),
        },
        {
            provide: IAM_DI_TOKENS.PERMISSION_CATALOG_READER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME],
            useFactory: (unitOfWork: IamUnitOfWorkPort): ReadPermissionCatalogsService => new ReadPermissionCatalogsService(unitOfWork),
        },
        {
            provide: IAM_DI_TOKENS.PLATFORM_OPERATOR_LISTER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME],
            useFactory: (unitOfWork: IamUnitOfWorkPort): ListPlatformOperatorsService => new ListPlatformOperatorsService(unitOfWork),
        },
        {
            provide: IAM_DI_TOKENS.PLATFORM_OPERATOR_BINDING_AUDIT_EVENTS,
            inject: [COMMON_DI_TOKENS.UUID_V7],
            useFactory: (uuidV7: UuidV7Port) => new CatalogPlatformOperatorBindingAuditEventFactoryAdapter(uuidV7),
        },
        {
            provide: IAM_DI_TOKENS.PLATFORM_OPERATOR_MANAGER,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                IAM_DI_TOKENS.PLATFORM_OPERATOR_BINDING_AUDIT_EVENTS,
                IAM_DI_TOKENS.OPERATOR_SESSION_AUDIT_EVENTS,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: PlatformOperatorBindingAuditEventFactoryPort,
                operatorSessionAuditEvents: OperatorSessionAuditEventFactoryPort
            ): ManagePlatformOperatorService | null => {
                // Operator proof freshness needs the configured provider clock bound, like the other operator use cases.
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return humanLoginConfiguration === undefined
                    ? null
                    : new ManagePlatformOperatorService(
                          unitOfWork,
                          clock,
                          auditEvents,
                          operatorSessionAuditEvents,
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.USER_STATUS_MANAGER,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                IAM_DI_TOKENS.USER_IDENTITY_AUDIT_EVENTS,
                IAM_DI_TOKENS.CUSTOMER_SESSION_AUDIT_EVENTS,
                IAM_DI_TOKENS.OPERATOR_SESSION_AUDIT_EVENTS,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: UserIdentityAuditEventFactoryPort,
                sessionAuditEvents: CustomerSessionAuditEventFactoryPort,
                operatorSessionAuditEvents: OperatorSessionAuditEventFactoryPort
            ) => {
                // Operator proof freshness needs the configured provider clock bound, like the other operator use cases.
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return humanLoginConfiguration === undefined
                    ? null
                    : new ManageUserStatusService(
                          unitOfWork,
                          clock,
                          auditEvents,
                          sessionAuditEvents,
                          operatorSessionAuditEvents,
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.PROVIDER_ACCOUNT_STATUS_SYNCHRONIZER,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                IAM_DI_TOKENS.USER_IDENTITY_AUDIT_EVENTS,
                IAM_DI_TOKENS.CUSTOMER_SESSION_AUDIT_EVENTS,
                IAM_DI_TOKENS.OPERATOR_SESSION_AUDIT_EVENTS,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: UserIdentityAuditEventFactoryPort,
                sessionAuditEvents: CustomerSessionAuditEventFactoryPort,
                operatorSessionAuditEvents: OperatorSessionAuditEventFactoryPort
            ): SynchronizeProviderAccountStatusService | null => {
                // Absent reader configuration disables detection entirely; a partial one fails startup.
                const configuration = readKeycloakAccountStatusSyncConfiguration();

                return configuration === undefined
                    ? null
                    : new SynchronizeProviderAccountStatusService(
                          unitOfWork,
                          new KeycloakAccountStatusReaderAdapter(configuration),
                          clock,
                          auditEvents,
                          sessionAuditEvents,
                          operatorSessionAuditEvents,
                          configuration.maxSuspensionsPerCycle
                      );
            },
        },
        {
            provide: ProviderAccountStatusSynchronizationScheduler,
            inject: [IAM_DI_TOKENS.PROVIDER_ACCOUNT_STATUS_SYNCHRONIZER],
            useFactory: (synchronizer: SynchronizeProviderAccountStatusService | null) => {
                const configuration = readKeycloakAccountStatusSyncConfiguration();

                return synchronizer === null || configuration === undefined
                    ? null
                    : new ProviderAccountStatusSynchronizationScheduler(synchronizer, configuration.intervalSeconds * 1_000);
            },
        },
        {
            provide: IAM_DI_TOKENS.CUSTOMER_IAM_ADMIN_PROVISIONER,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                COMMON_DI_TOKENS.UUID_V7,
                IAM_DI_TOKENS.ROLE_MANAGEMENT_AUDIT_EVENTS,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                uuidV7: UuidV7Port,
                auditEvents: RoleManagementAuditEventFactoryPort
            ) => {
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return humanLoginConfiguration === undefined
                    ? null
                    : new ProvisionCustomerIamAdminService(
                          unitOfWork,
                          clock,
                          uuidV7,
                          auditEvents,
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: ProvisionUserIdentityService,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                IAM_DI_TOKENS.USER_IDENTITY_AUDIT_EVENTS,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: UserIdentityAuditEventFactoryPort
            ) => new ProvisionUserIdentityService(unitOfWork, clock, auditEvents),
        },
        {
            provide: IAM_DI_TOKENS.OPERATOR_USER_PROVISIONER,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                COMMON_DI_TOKENS.UUID_V7,
                IAM_DI_TOKENS.USER_IDENTITY_AUDIT_EVENTS,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                uuidV7: UuidV7Port,
                auditEvents: UserIdentityAuditEventFactoryPort
            ) => {
                // Operator proof freshness needs the provider clock bound, and only a configured login issuer is trusted.
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                if (humanLoginConfiguration === undefined) {
                    return null;
                }

                const trustedIssuers = [
                    ...new Set([humanLoginConfiguration.issuer, readKeycloakOperatorLoginConfiguration()?.issuer ?? humanLoginConfiguration.issuer]),
                ];

                return new ProvisionUserByOperatorService(
                    unitOfWork,
                    clock,
                    uuidV7,
                    auditEvents,
                    trustedIssuers,
                    humanLoginConfiguration.clockUncertaintyMs
                );
            },
        },
        {
            provide: IAM_DI_TOKENS.OPERATOR_CUSTOMER_MEMBERSHIP_CREATOR,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, IAM_DI_TOKENS.MEMBERSHIP_AUDIT_EVENTS],
            useFactory: (unitOfWork: IamUnitOfWorkPort, clock: ClockPort, auditEvents: MembershipAuditEventFactoryPort) => {
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return humanLoginConfiguration === undefined
                    ? null
                    : new CreateCustomerMembershipByOperatorService(
                          unitOfWork,
                          clock,
                          auditEvents,
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.OPERATOR_TENANT_MEMBERSHIP_CREATOR,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, IAM_DI_TOKENS.MEMBERSHIP_AUDIT_EVENTS],
            useFactory: (unitOfWork: IamUnitOfWorkPort, clock: ClockPort, auditEvents: MembershipAuditEventFactoryPort) => {
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return humanLoginConfiguration === undefined
                    ? null
                    : new CreateTenantMembershipByOperatorService(
                          unitOfWork,
                          clock,
                          auditEvents,
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.AUTHENTICATION_CONFIGURATION_MANAGER,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                IAM_DI_TOKENS.AUTHENTICATION_CONFIGURATION_AUDIT_EVENTS,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: AuthenticationConfigurationAuditEventFactoryPort
            ) => {
                // The approvable connection and its issuer come from configuration only, never from a request.
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return humanLoginConfiguration === undefined
                    ? null
                    : new ManageAuthenticationConfigurationService(
                          unitOfWork,
                          clock,
                          auditEvents,
                          Object.freeze({
                              connectionId: humanLoginConfiguration.connectionId,
                              issuer: humanLoginConfiguration.issuer,
                          }),
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.MACHINE_PRINCIPAL_CREATOR,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                COMMON_DI_TOKENS.UUID_V7,
                IAM_DI_TOKENS.MACHINE_PRINCIPAL_AUDIT_EVENTS,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                uuidV7: UuidV7Port,
                auditEvents: MachinePrincipalAuditEventFactoryPort
            ) => {
                // Same gate as catalog and role administration: operator proof freshness needs the provider clock bound.
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return humanLoginConfiguration === undefined
                    ? null
                    : new CreateMachinePrincipalService(
                          unitOfWork,
                          clock,
                          uuidV7,
                          auditEvents,
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.MACHINE_BINDING_ADDER,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                COMMON_DI_TOKENS.UUID_V7,
                IAM_DI_TOKENS.MACHINE_PRINCIPAL_AUDIT_EVENTS,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                uuidV7: UuidV7Port,
                auditEvents: MachinePrincipalAuditEventFactoryPort
            ) => {
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return humanLoginConfiguration === undefined
                    ? null
                    : new AddMachineClientBindingService(
                          unitOfWork,
                          clock,
                          uuidV7,
                          auditEvents,
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.MACHINE_BINDING_RETIRER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, IAM_DI_TOKENS.MACHINE_PRINCIPAL_AUDIT_EVENTS],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: MachinePrincipalAuditEventFactoryPort
            ) => {
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return humanLoginConfiguration === undefined
                    ? null
                    : new RetireMachineClientBindingService(
                          unitOfWork,
                          clock,
                          auditEvents,
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.MACHINE_PRINCIPAL_RETIRER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, IAM_DI_TOKENS.MACHINE_PRINCIPAL_AUDIT_EVENTS],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: MachinePrincipalAuditEventFactoryPort
            ) => {
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return humanLoginConfiguration === undefined
                    ? null
                    : new RetireMachinePrincipalService(
                          unitOfWork,
                          clock,
                          auditEvents,
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.MACHINE_PRINCIPAL_READER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME],
            useFactory: (unitOfWork: IamUnitOfWorkPort) => new ReadMachinePrincipalsService(unitOfWork),
        },
        {
            provide: ResolveMachinePrincipalService,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME],
            useFactory: (unitOfWork: IamUnitOfWorkPort) => new ResolveMachinePrincipalService(unitOfWork),
        },
        {
            provide: CreateCustomerMembershipService,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, IAM_DI_TOKENS.MEMBERSHIP_AUDIT_EVENTS],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: MembershipAuditEventFactoryPort
            ) => new CreateCustomerMembershipService(unitOfWork, clock, auditEvents),
        },
        {
            provide: IAM_DI_TOKENS.MEMBERSHIP_LABEL_SETTER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, IAM_DI_TOKENS.MEMBERSHIP_AUDIT_EVENTS],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: MembershipAuditEventFactoryPort
            ): SetMembershipDisplayLabelService => new SetMembershipDisplayLabelService(unitOfWork, clock, auditEvents),
        },
        {
            provide: IAM_DI_TOKENS.MEMBERSHIP_STATUS_SETTER,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                IAM_DI_TOKENS.MEMBERSHIP_AUDIT_EVENTS,
                IAM_DI_TOKENS.CUSTOMER_SESSION_AUDIT_EVENTS,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: MembershipAuditEventFactoryPort,
                sessionAuditEvents: CustomerSessionAuditEventFactoryPort
            ): SetMembershipStatusService => new SetMembershipStatusService(unitOfWork, clock, auditEvents, sessionAuditEvents),
        },
        {
            provide: CreateTenantMembershipService,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK, IAM_DI_TOKENS.MEMBERSHIP_AUDIT_EVENTS],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: MembershipAuditEventFactoryPort
            ) => new CreateTenantMembershipService(unitOfWork, clock, auditEvents),
        },
        {
            provide: RevokeCustomerSessionService,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                IAM_DI_TOKENS.CUSTOMER_SESSION_AUDIT_EVENTS,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: CustomerSessionAuditEventFactoryPort
            ) => new RevokeCustomerSessionService(unitOfWork, clock, auditEvents),
        },
        {
            provide: LogoutCustomerSessionService,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_AUTHENTICATOR,
                COMMON_DI_TOKENS.CLOCK,
                IAM_DI_TOKENS.CUSTOMER_SESSION_AUDIT_EVENTS,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                authenticator: AuthenticateCustomerAccessTokenService | null,
                clock: ClockPort,
                auditEvents: CustomerSessionAuditEventFactoryPort
            ): LogoutCustomerSessionService | null =>
                authenticator === null
                    ? null
                    : new LogoutCustomerSessionService(unitOfWork, authenticator, clock, auditEvents),
        },
        {
            provide: IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_RUNTIME,
            useFactory: (): AtomicCustomerAccessTokenAdapter | null =>
                createAccessTokenRuntime(readCustomerAccessTokenRuntimeConfiguration()),
        },
        {
            provide: IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_SIGNER,
            inject: [IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_RUNTIME],
            useFactory: configuredSigner,
        },
        {
            provide: IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_VERIFIER,
            inject: [IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_RUNTIME],
            useFactory: configuredVerifier,
        },
        {
            provide: IAM_DI_TOKENS.ACCESS_TOKEN_PUBLIC_KEY_SET,
            inject: [IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_RUNTIME],
            useFactory: configuredPublicKeySet,
        },
        {
            provide: IAM_DI_TOKENS.OPERATOR_ACCESS_TOKEN_SIGNER,
            inject: [IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_RUNTIME],
            useFactory: configuredOperatorSigner,
        },
        {
            provide: IAM_DI_TOKENS.OPERATOR_ACCESS_TOKEN_VERIFIER,
            inject: [IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_RUNTIME],
            useFactory: configuredOperatorVerifier,
        },
        {
            provide: IAM_DI_TOKENS.MACHINE_ACCESS_TOKEN_SIGNER,
            inject: [IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_RUNTIME],
            useFactory: configuredMachineSigner,
        },
        {
            provide: IAM_DI_TOKENS.MACHINE_ACCESS_TOKEN_VERIFIER,
            inject: [IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_RUNTIME],
            useFactory: configuredMachineVerifier,
        },
        {
            provide: IAM_DI_TOKENS.MACHINE_TOKEN_SCOPE_POLICY,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME],
            useFactory: (unitOfWork: IamUnitOfWorkPort): MachineTokenScopePolicyPort =>
                new SqliteMachineTokenScopePolicyAdapter(unitOfWork),
        },
        {
            provide: LocalCustomerAccessTokenRuntimeConfigurationAdapter,
            inject: [IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_RUNTIME],
            useFactory: (runtime: AtomicCustomerAccessTokenAdapter | null): CustomerAccessTokenRuntimeConfigurationPort | null =>
                runtime === null ? null : new LocalCustomerAccessTokenRuntimeConfigurationAdapter(runtime),
        },
        {
            provide: ReloadCustomerAccessTokenRuntimeConfigurationService,
            inject: [LocalCustomerAccessTokenRuntimeConfigurationAdapter],
            useFactory: (configuration: CustomerAccessTokenRuntimeConfigurationPort | null) =>
                configuration === null ? null : new ReloadCustomerAccessTokenRuntimeConfigurationService(configuration),
        },
        {
            provide: CustomerAccessTokenRuntimeConfigurationSignalHandler,
            inject: [ReloadCustomerAccessTokenRuntimeConfigurationService],
            useFactory: (reloadConfiguration: ReloadCustomerAccessTokenRuntimeConfigurationService | null) =>
                reloadConfiguration === null
                    ? null
                    : new CustomerAccessTokenRuntimeConfigurationSignalHandler(reloadConfiguration),
        },
        {
            provide: IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_AUTHENTICATOR,
            inject: [
                IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_VERIFIER,
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
            ],
            useFactory: (
                verifier: CustomerAccessTokenVerifierPort | null,
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort
            ): AuthenticateCustomerAccessTokenService | null =>
                verifier === null ? null : new AuthenticateCustomerAccessTokenService(verifier, unitOfWork, clock),
        },
        {
            provide: IAM_DI_TOKENS.CUSTOMER_OPERATION_AUTHORIZER,
            inject: [
                IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_VERIFIER,
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                IAM_DI_TOKENS.AUTHORIZATION_DECISION_DENIAL_RECORDER,
            ],
            useFactory: (
                verifier: CustomerAccessTokenVerifierPort | null,
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                denials: AuthorizationDecisionDenialRecorderPort
            ): AuthorizeCustomerOperationService | null => {
                // Same gate as the other human-session services: proof freshness needs the configured provider clock bound.
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return verifier === null || humanLoginConfiguration === undefined
                    ? null
                    : new AuthorizeCustomerOperationService(
                          verifier,
                          unitOfWork,
                          clock,
                          humanLoginConfiguration.clockUncertaintyMs,
                          denials
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.PLATFORM_OPERATOR_AUTHORIZER,
            inject: [IAM_DI_TOKENS.OPERATOR_ACCESS_TOKEN_VERIFIER, IAM_DI_TOKENS.SQLITE_RUNTIME, COMMON_DI_TOKENS.CLOCK],
            useFactory: (
                operatorVerifier: OperatorAccessTokenVerifierPort | null,
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort
            ): AuthorizePlatformOperatorService | null => {
                // Same gate as the other operator use cases: proof freshness needs the configured provider clock bound.
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return operatorVerifier === null || humanLoginConfiguration === undefined
                    ? null
                    : new AuthorizePlatformOperatorService(
                          operatorVerifier,
                          unitOfWork,
                          clock,
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.OPERATOR_SESSION_CREATOR,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                IAM_DI_TOKENS.OPERATOR_SESSION_AUDIT_EVENTS,
                COMMON_DI_TOKENS.UUID_V7,
                COMMON_DI_TOKENS.REFRESH_CREDENTIALS,
                IAM_DI_TOKENS.OPERATOR_ACCESS_TOKEN_SIGNER,
                COMMON_DI_TOKENS.DURATION_PARSER,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: OperatorSessionAuditEventFactoryPort,
                uuidV7: UuidV7Port,
                refreshCredentials: RefreshCredentialPort,
                accessTokens: OperatorAccessTokenPort | null,
                durationParser: DurationParserPort
            ): CreateOperatorSessionService | null => {
                // Like the other operator use cases, proof freshness needs the configured provider clock bound.
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                return accessTokens === null || humanLoginConfiguration === undefined
                    ? null
                    : new CreateOperatorSessionService(
                          unitOfWork,
                          clock,
                          auditEvents,
                          uuidV7,
                          refreshCredentials,
                          accessTokens,
                          durationParser,
                          humanLoginConfiguration.clockUncertaintyMs
                      );
            },
        },
        {
            provide: IAM_DI_TOKENS.OPERATOR_SESSION_REFRESHER,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                IAM_DI_TOKENS.OPERATOR_SESSION_AUDIT_EVENTS,
                COMMON_DI_TOKENS.REFRESH_CREDENTIALS,
                IAM_DI_TOKENS.AUDIT_FAILURE_LOGGER,
                IAM_DI_TOKENS.OPERATOR_ACCESS_TOKEN_SIGNER,
                COMMON_DI_TOKENS.DURATION_PARSER,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: OperatorSessionAuditEventFactoryPort,
                refreshCredentials: RefreshCredentialPort,
                failureLogger: AuditFailureLoggerPort,
                accessTokens: OperatorAccessTokenPort | null,
                durationParser: DurationParserPort
            ): RefreshOperatorSessionService | null =>
                // Without a signing key a rotation could consume the credential and still issue nothing.
                accessTokens === null
                    ? null
                    : new RefreshOperatorSessionService(
                          unitOfWork,
                          clock,
                          auditEvents,
                          refreshCredentials,
                          failureLogger,
                          accessTokens,
                          durationParser
                      ),
        },
        {
            provide: IAM_DI_TOKENS.OPERATOR_SESSION_LOGOUT,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                IAM_DI_TOKENS.OPERATOR_SESSION_AUDIT_EVENTS,
                IAM_DI_TOKENS.OPERATOR_ACCESS_TOKEN_VERIFIER,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: OperatorSessionAuditEventFactoryPort,
                verifier: OperatorAccessTokenVerifierPort | null
            ): LogoutOperatorSessionService | null =>
                verifier === null
                    ? null
                    : new LogoutOperatorSessionService(
                          unitOfWork,
                          new AuthenticateOperatorAccessTokenService(verifier, unitOfWork, clock),
                          clock,
                          auditEvents
                      ),
        },
        {
            provide: IAM_DI_TOKENS.CUSTOMER_SESSION_SWITCHER,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_AUTHENTICATOR,
                IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_SIGNER,
                COMMON_DI_TOKENS.REFRESH_CREDENTIALS,
                IAM_DI_TOKENS.CUSTOMER_CONFIG,
                COMMON_DI_TOKENS.DURATION_PARSER,
                COMMON_DI_TOKENS.CLOCK,
                COMMON_DI_TOKENS.UUID_V7,
                IAM_DI_TOKENS.CUSTOMER_SESSION_AUDIT_EVENTS,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                authenticator: AuthenticateCustomerAccessTokenService | null,
                accessTokens: CustomerAccessTokenPort | null,
                refreshCredentials: RefreshCredentialPort,
                customerConfig: CustomerConfigPort,
                durationParser: DurationParserPort,
                clock: ClockPort,
                uuidV7: UuidV7Port,
                auditEvents: CustomerSessionAuditEventFactoryPort
            ): SwitchCustomerSessionService | null => {
                const humanLoginConfiguration = readKeycloakHumanLoginConfiguration();

                if (authenticator === null || accessTokens === null || humanLoginConfiguration === undefined) {
                    return null;
                }

                return new SwitchCustomerSessionService(
                    unitOfWork,
                    authenticator,
                    accessTokens,
                    refreshCredentials,
                    customerConfig,
                    durationParser,
                    clock,
                    uuidV7,
                    auditEvents,
                    humanLoginConfiguration.connectionId,
                    humanLoginConfiguration.issuer,
                    humanLoginConfiguration.clockUncertaintyMs
                );
            },
        },
        CUSTOMER_SELECTION_CONFIRMER_PROVIDER,
        CUSTOMER_SELECTION_LISTER_PROVIDER,
        CUSTOMER_SELECTION_CANCELLER_PROVIDER,
        HUMAN_HTTP_CONFIGURATION_PROVIDER,
        KEYCLOAK_HUMAN_LOGIN_FLOW_PROVIDER,
        KEYCLOAK_OPERATOR_LOGIN_FLOW_PROVIDER,
        OPERATOR_LOGIN_SIGNED_IN_PATH_PROVIDER,
        KEYCLOAK_MACHINE_CREDENTIALS_AUTHENTICATOR_PROVIDER,
        MACHINE_CLIENT_CREDENTIALS_FLOW_PROVIDER,
        MACHINE_TOKEN_DENIAL_RECORDER_PROVIDER,
        MACHINE_TOKEN_ISSUANCE_RECORDER_PROVIDER,
        AUTHORIZATION_DECISION_DENIAL_RECORDER_PROVIDER,
        MACHINE_TOKEN_ISSUANCE_FLOW_PROVIDER,
        MACHINE_ACCESS_TOKEN_AUTHENTICATOR_PROVIDER,
        MACHINE_OPERATION_AUTHORIZER_PROVIDER,
        {
            provide: RotateCustomerSessionRefreshCredentialService,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                IAM_DI_TOKENS.CUSTOMER_SESSION_AUDIT_EVENTS,
                COMMON_DI_TOKENS.REFRESH_CREDENTIALS,
                IAM_DI_TOKENS.AUDIT_FAILURE_LOGGER,
                IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_SIGNER,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                auditEvents: CustomerSessionAuditEventFactoryPort,
                refreshCredentials: RefreshCredentialPort,
                failureLogger: AuditFailureLoggerPort,
                accessTokens: CustomerAccessTokenPort | null
            ) =>
                new RotateCustomerSessionRefreshCredentialService(
                    unitOfWork,
                    clock,
                    auditEvents,
                    refreshCredentials,
                    failureLogger,
                    accessTokens
                ),
        },
        {
            provide: IAM_DI_TOKENS.CUSTOMER_MEMBERSHIP_LISTER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME],
            useFactory: (unitOfWork: IamUnitOfWorkPort): ListMembershipsService => new ListMembershipsService(unitOfWork),
        },
        {
            provide: IAM_DI_TOKENS.CUSTOMER_ROLE_READER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME],
            useFactory: (unitOfWork: IamUnitOfWorkPort): ReadCustomerRoleService => new ReadCustomerRoleService(unitOfWork),
        },
        {
            provide: IAM_DI_TOKENS.ROLE_ASSIGNMENT_LISTER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME],
            useFactory: (unitOfWork: IamUnitOfWorkPort): ListRoleAssignmentsService => new ListRoleAssignmentsService(unitOfWork),
        },
        {
            provide: IAM_DI_TOKENS.CUSTOMER_ROLE_LISTER,
            inject: [IAM_DI_TOKENS.SQLITE_RUNTIME],
            useFactory: (unitOfWork: IamUnitOfWorkPort): ListCustomerRolesService => new ListCustomerRolesService(unitOfWork),
        },
        {
            provide: IAM_DI_TOKENS.CUSTOMER_SESSION_REFRESHER,
            inject: [
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                RotateCustomerSessionRefreshCredentialService,
                COMMON_DI_TOKENS.REFRESH_CREDENTIALS,
                IAM_DI_TOKENS.CUSTOMER_CONFIG,
                COMMON_DI_TOKENS.DURATION_PARSER,
                COMMON_DI_TOKENS.CLOCK,
                IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_SIGNER,
            ],
            useFactory: (
                unitOfWork: IamUnitOfWorkPort,
                rotation: RotateCustomerSessionRefreshCredentialService,
                refreshCredentials: RefreshCredentialPort,
                customerConfig: CustomerConfigPort,
                durationParser: DurationParserPort,
                clock: ClockPort,
                accessTokens: CustomerAccessTokenPort | null
            ): RefreshCustomerSessionService | null =>
                // Without a signing key a rotation could consume the credential and still issue nothing.
                accessTokens === null
                    ? null
                    : new RefreshCustomerSessionService(
                          unitOfWork,
                          rotation,
                          refreshCredentials,
                          customerConfig,
                          durationParser,
                          clock
                      ),
        },
        { provide: IAM_DI_TOKENS.CUSTOMER_CONFIG, useClass: DefaultConfigAdapter },
        KEYCLOAK_BOOTSTRAP_FLOW_PROVIDER,
        { provide: IAM_DI_TOKENS.ORGANIZATION_DIRECTORY, useClass: FakeOrganizationAdapter },
        {
            provide: OpenTelemetryMetricsRuntime,
            useFactory: (): OpenTelemetryMetricsRuntime =>
                new OpenTelemetryMetricsRuntime(readOpenTelemetryMetricsConfiguration()),
        },
        {
            provide: IAM_DI_TOKENS.AUDIT_WRITE_METRICS,
            inject: [OpenTelemetryMetricsRuntime],
            useFactory: (runtime: OpenTelemetryMetricsRuntime): OpenTelemetryAuditWriteMetricsAdapter =>
                new OpenTelemetryAuditWriteMetricsAdapter(runtime.meter),
        },
        { provide: IAM_DI_TOKENS.SQLITE_DATABASE_PATH, useFactory: readSqliteDatabasePath },
        {
            provide: IAM_DI_TOKENS.SQLITE_RUNTIME,
            inject: [
                IAM_DI_TOKENS.SQLITE_DATABASE_PATH,
                IAM_DI_TOKENS.AUDIT_WRITE_METRICS,
                IAM_DI_TOKENS.AUDIT_FAILURE_LOGGER,
            ],
            useFactory: (
                filename: string,
                metrics: AuditWriteMetricsPort,
                failureLogger: AuditFailureLoggerPort
            ): SqliteApplicationRuntime => new SqliteApplicationRuntime(filename, metrics, failureLogger),
        },
        { provide: IAM_DI_TOKENS.OUTBOX_DELIVERY, useExisting: IAM_DI_TOKENS.SQLITE_RUNTIME },
        { provide: IAM_DI_TOKENS.OUTBOX_METRICS, useExisting: IAM_DI_TOKENS.SQLITE_RUNTIME },
        ...LOCAL_OUTBOX_PUBLISHER_PROVIDERS,
        { provide: IAM_DI_TOKENS.AUDIT_RETENTION_MAINTENANCE, useExisting: IAM_DI_TOKENS.SQLITE_RUNTIME },
        {
            provide: IAM_DI_TOKENS.AUDIT_RETENTION_CLEANUP,
            inject: [
                IAM_DI_TOKENS.CUSTOMER_CONFIG,
                COMMON_DI_TOKENS.DURATION_PARSER,
                IAM_DI_TOKENS.AUDIT_RETENTION_MAINTENANCE,
                COMMON_DI_TOKENS.CLOCK,
            ],
            useFactory: (
                config: CustomerConfigPort,
                durationParser: DurationParserPort,
                maintenance: AuditRetentionMaintenancePort,
                clock: ClockPort
            ): AuditRetentionCleanupService =>
                new AuditRetentionCleanupService(config, durationParser, maintenance, clock),
        },
        { provide: IAM_DI_TOKENS.SESSION_RETENTION_MAINTENANCE, useExisting: IAM_DI_TOKENS.SQLITE_RUNTIME },
        {
            provide: IAM_DI_TOKENS.SESSION_RETENTION_CLEANUP,
            inject: [
                IAM_DI_TOKENS.SESSION_RETENTION_MAINTENANCE,
                COMMON_DI_TOKENS.CLOCK,
                COMMON_DI_TOKENS.DURATION_PARSER,
            ],
            useFactory: (
                maintenance: SessionRetentionMaintenancePort,
                clock: ClockPort,
                durationParser: DurationParserPort
            ): SessionRetentionCleanupService =>
                new SessionRetentionCleanupService(
                    maintenance,
                    clock,
                    // An out-of-policy retention fails startup rather than silently keeping or purging sessions.
                    resolveSessionCleanupRetentionMs(durationParser, clock.now(), readSessionCleanupConfiguration().retention)
                ),
        },
        {
            provide: OrganizationFakeSnapshotStartup,
            inject: [
                IAM_DI_TOKENS.ORGANIZATION_DIRECTORY,
                IAM_DI_TOKENS.ORGANIZATION_EVENT_APPLIER,
                IAM_DI_TOKENS.SQLITE_RUNTIME,
                COMMON_DI_TOKENS.CLOCK,
                COMMON_DI_TOKENS.UUID_V7,
            ],
            useFactory: (
                directory: OrganizationDirectoryPort,
                applier: ApplyOrganizationEventService,
                unitOfWork: IamUnitOfWorkPort,
                clock: ClockPort,
                uuidV7: UuidV7Port
            ) =>
                new OrganizationFakeSnapshotStartup(
                    readOrganizationFakeBootstrapConfiguration().enabled,
                    new ResyncOrganizationProjectionService(
                        new FakeOrganizationSnapshotSourceAdapter(directory, FAKE_ORGANIZATION_SNAPSHOT_REVISION),
                        applier,
                        unitOfWork,
                        clock,
                        uuidV7
                    )
                ),
        },
        {
            // The inter-BC gRPC transport (ADR-099): off unless `IAM_GRPC_CONFIGURATION_FILE` is set, and then it must
            // be backed by the human-session services it decides with, never silently half-composed.
            provide: IamAuthorizationGrpcServer,
            inject: [
                IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_AUTHENTICATOR,
                IAM_DI_TOKENS.CUSTOMER_OPERATION_AUTHORIZER,
                IAM_DI_TOKENS.MACHINE_OPERATION_AUTHORIZER,
                COMMON_DI_TOKENS.UUID_V7,
            ],
            useFactory: (
                authenticator: AuthenticateCustomerAccessTokenService | null,
                authorizer: AuthorizeCustomerOperationService | null,
                machineAuthorizer: AuthorizeMachineOperationService | null,
                uuidV7: UuidV7Port
            ): IamAuthorizationGrpcServer | null => {
                const configuration = readGrpcServerConfiguration();

                if (configuration === undefined) {
                    return null;
                }

                if (authenticator === null || authorizer === null) {
                    throw new Error('The IAM gRPC transport requires the customer session configuration.');
                }

                // A BC that may ask machine decisions needs a verifier for IAM machine tokens: never half-composed.
                if (machineAuthorizer === null && configuration.callers.some(caller => caller.allowedMethods.has('CheckMachinePermission'))) {
                    throw new Error('The IAM gRPC transport requires the machine token configuration.');
                }

                return new IamAuthorizationGrpcServer(
                    configuration,
                    new PinnedFingerprintBcCallerIdentityResolver(configuration.callers),
                    new IamAuthorizationHandlers(authenticator, authorizer, machineAuthorizer),
                    new GrpcCoordinationIdMetadataAdapter(uuidV7)
                );
            },
        },
        { provide: IAM_DI_TOKENS.MAINTENANCE_LEASES, useExisting: IAM_DI_TOKENS.SQLITE_RUNTIME },
        {
            provide: IAM_DI_TOKENS.MAINTENANCE_WORKER_ID,
            inject: [COMMON_DI_TOKENS.UUID_V7],
            useFactory: (uuidV7: UuidV7Port): string => uuidV7.generate(),
        },
        {
            provide: SessionRetentionCleanupScheduler,
            inject: [
                IAM_DI_TOKENS.SESSION_RETENTION_CLEANUP,
                IAM_DI_TOKENS.MAINTENANCE_LEASES,
                IAM_DI_TOKENS.MAINTENANCE_WORKER_ID,
                COMMON_DI_TOKENS.CLOCK,
            ],
            useFactory: (
                cleanup: SessionRetentionCleanupService,
                leases: MaintenanceLeasePort,
                workerId: string,
                clock: ClockPort
            ) => {
                const intervalMs = readSessionCleanupConfiguration().intervalSeconds * 1_000;

                return new SessionRetentionCleanupScheduler(
                    cleanup,
                    intervalMs,
                    undefined,
                    new MaintenanceLease(leases, clock, 'session-retention-cleanup', workerId, intervalMs)
                );
            },
        },
        {
            provide: AuditRetentionCleanupScheduler,
            inject: [
                IAM_DI_TOKENS.AUDIT_RETENTION_CLEANUP,
                IAM_DI_TOKENS.MAINTENANCE_LEASES,
                IAM_DI_TOKENS.MAINTENANCE_WORKER_ID,
                COMMON_DI_TOKENS.CLOCK,
            ],
            useFactory: (
                cleanup: AuditRetentionCleanupService,
                leases: MaintenanceLeasePort,
                workerId: string,
                clock: ClockPort
            ) => {
                const intervalMs = readAuditCleanupConfiguration().intervalSeconds * 1_000;

                return new AuditRetentionCleanupScheduler(
                    cleanup,
                    intervalMs,
                    undefined,
                    new MaintenanceLease(leases, clock, 'audit-retention-cleanup', workerId, intervalMs)
                );
            },
        },
        {
            provide: OpenTelemetryMetricsBinding,
            inject: [
                OpenTelemetryMetricsRuntime,
                IAM_DI_TOKENS.AUDIT_WRITE_METRICS,
                IAM_DI_TOKENS.OUTBOX_METRICS,
                COMMON_DI_TOKENS.CLOCK,
            ],
            useFactory: (
                runtime: OpenTelemetryMetricsRuntime,
                auditMetrics: AuditWriteMetricsPort,
                outboxMetrics: OutboxMetricsPort,
                clock: ClockPort
            ): OpenTelemetryMetricsBinding =>
                runtime.bindOperationalMetrics(auditMetrics, outboxMetrics, clock),
        },
    ],
})
export class AppModule {}
