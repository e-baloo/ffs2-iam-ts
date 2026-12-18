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

import { generateKeyPairSync } from 'node:crypto';
import { createServer } from 'node:net';
import { chmodSync, mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ChannelCredentials, status as grpcStatus, type ServiceError } from '@grpc/grpc-js';
import { MODULE_METADATA } from '@nestjs/common/constants';
import { Test, type TestingModule } from '@nestjs/testing';
import { decodeProtectedHeader, SignJWT } from 'jose';
import { describe, expect, it, vi } from 'vitest';
import { AuthenticateCustomerAccessTokenService } from './application/authentication/AuthenticateCustomerAccessTokenService';
import { KeycloakHumanLoginCallbackError } from './application/authentication/CompleteKeycloakHumanLoginCallbackService';
import type { ManageRoleAssignmentsService } from './application/authorization/ManageRoleAssignmentsService';
import type { ManageRolePermissionsService } from './application/authorization/ManageRolePermissionsService';
import type { RevokePermissionCatalogApprovalService } from './application/authorization/RevokePermissionCatalogApprovalService';
import type { ManageRolesService } from './application/authorization/ManageRolesService';
import type { AddMachineClientBindingService } from './application/machines/AddMachineClientBindingService';
import type { AuthorizeMachineOperationService } from './application/machines/AuthorizeMachineOperationService';
import type { CreateMachinePrincipalService } from './application/machines/CreateMachinePrincipalService';
import type { RetireMachineClientBindingService } from './application/machines/RetireMachineClientBindingService';
import type { RetireMachinePrincipalService } from './application/machines/RetireMachinePrincipalService';
import { AuthorizeCustomerOperationService } from './application/authorization/AuthorizeCustomerOperationService';
import { LogoutCustomerSessionService } from './application/sessions/LogoutCustomerSessionService';
import { ProviderAccountStatusSynchronizationScheduler } from './adapters/outbound/scheduling/ProviderAccountStatusSynchronizationScheduler';
import { ReloadCustomerAccessTokenRuntimeConfigurationService } from './application/configuration/ReloadCustomerAccessTokenRuntimeConfigurationService';
import { AppModule } from './app.module';
import { createSelfSignedTestCertificate } from './adapters/inbound/grpc/GrpcTestCertificates';
import { IamAuthorizationGrpcServer } from './adapters/inbound/grpc/IamAuthorizationGrpcServer';
import { loadIamAuthorizationClient } from './adapters/inbound/grpc/IamAuthorizationProto';
import type { KeycloakHumanLoginFlowPort } from './application/authentication/KeycloakHumanLoginFlowPort';
import { AdminMembershipsController } from './adapters/inbound/http/AdminMembershipsController';
import { OperatorAuthController } from './adapters/inbound/http/OperatorAuthController';
import { OperatorController } from './adapters/inbound/http/OperatorController';
import { OperatorReadController } from './adapters/inbound/http/OperatorReadController';
import { OperatorMachinePrincipalController } from './adapters/inbound/http/OperatorMachinePrincipalController';
import { ManageAuthenticationConfigurationService } from './application/authentication/ManageAuthenticationConfigurationService';
import { OperatorAuthenticationConfigurationController } from './adapters/inbound/http/OperatorAuthenticationConfigurationController';
import { OperatorProvisioningController } from './adapters/inbound/http/OperatorProvisioningController';
import type { ProvisionUserByOperatorService } from './application/identities/ProvisionUserByOperatorService';
import type { CreateCustomerMembershipByOperatorService } from './application/memberships/CreateCustomerMembershipByOperatorService';
import type { CreateTenantMembershipByOperatorService } from './application/memberships/CreateTenantMembershipByOperatorService';
import { OperatorRoleController } from './adapters/inbound/http/OperatorRoleController';
import { AdminRolesController } from './adapters/inbound/http/AdminRolesController';
import { CustomerSelectionController } from './adapters/inbound/http/CustomerSelectionController';
import { CustomerSessionController } from './adapters/inbound/http/CustomerSessionController';
import { HumanLoginController } from './adapters/inbound/http/HumanLoginController';
import { SessionRetentionCleanupScheduler } from './adapters/outbound/scheduling/SessionRetentionCleanupScheduler';
import { AuditRetentionCleanupScheduler } from './adapters/outbound/scheduling/AuditRetentionCleanupScheduler';
import { KeycloakBootstrapController } from './adapters/inbound/http/KeycloakBootstrapController';
import { KEYCLOAK_WEBAUTHN_UV_AMR } from './adapters/outbound/oidc/KeycloakAuthenticationEvidenceAdapter';
import { SqliteUnitOfWorkAdapter } from './adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from './domain/durations';
import type { IamTransactionPort } from './application/ports/IamTransactionPort';
import { IAM_DI_TOKENS } from './application/ports/di/tokens';
import { HealthController } from './health/HealthController';
import { JwksController } from './adapters/inbound/http/JwksController';
import { MachineTokenController } from './adapters/inbound/http/MachineTokenController';
import type { CustomerAccessTokenPort } from './application/ports/CustomerAccessTokenPort';
import type { MachineAccessTokenSignerPort, MachineAccessTokenVerifierPort } from './application/ports/MachineAccessTokenPort';
import type { MachineTokenScopePolicyPort } from './application/ports/MachineTokenScopePolicyPort';
import { parseCustomerId, parseMachineClientBindingId, parseServicePrincipalId } from './domain/identifiers';
import { parseUuidV7 } from './types/UuidV7';
import { ResolveMachinePrincipalService } from './application/machines/ResolveMachinePrincipalService';

const HUMAN_ISSUER = 'https://keycloak.example.test/realms/iam';
const HUMAN_CLIENT_ID = 'synthetic-human-client';
const HUMAN_TOKEN_ENDPOINT = `${HUMAN_ISSUER}/protocol/openid-connect/token`;
const HUMAN_JWKS_URI = `${HUMAN_ISSUER}/protocol/openid-connect/certs`;
const HUMAN_REDIRECT_URI = 'https://iam.example.test/auth/oidc/human/callback';
const CONNECTION_ID = 'keycloak-human-login';
const USER_ID = 'user-human-login-synthetic';
const SUBJECT = 'synthetic-human-login-subject';
const CUSTOMER_ID = '1000000001';
const IAM_ISSUER = 'https://iam.example.test';
const IAM_AUDIENCE = 'ffs2-api';
const IAM_KEY_ID = 'synthetic-iam-signing-key';

const CONFIGURATION_KEYS = [
    'IAM_ORGANIZATION_FAKE_BOOTSTRAP',
    'IAM_GRPC_CONFIGURATION_FILE',
    'IAM_KEYCLOAK_STATUS_ISSUER',
    'IAM_KEYCLOAK_STATUS_CLIENT_ID',
    'IAM_KEYCLOAK_STATUS_CLIENT_SECRET',
    'IAM_KEYCLOAK_STATUS_ALLOW_INSECURE_LOCALHOST',
    'IAM_KEYCLOAK_STATUS_SYNC_INTERVAL_SECONDS',
    'IAM_KEYCLOAK_STATUS_SYNC_MAX_SUSPENSIONS_PER_CYCLE',
    'IAM_KEYCLOAK_CONNECTION_ID',
    'IAM_KEYCLOAK_ISSUER',
    'IAM_KEYCLOAK_CLIENT_ID',
    'IAM_KEYCLOAK_CLIENT_SECRET',
    'IAM_KEYCLOAK_BOOTSTRAP_SUBJECT',
    'IAM_KEYCLOAK_AUTHORIZATION_ENDPOINT',
    'IAM_KEYCLOAK_TOKEN_ENDPOINT',
    'IAM_KEYCLOAK_JWKS_URI',
    'IAM_KEYCLOAK_REDIRECT_URI',
    'IAM_KEYCLOAK_CLOCK_UNCERTAINTY_MS',
    'IAM_KEYCLOAK_ALLOW_INSECURE_LOCALHOST',
    'IAM_KEYCLOAK_HUMAN_LOGIN_CONNECTION_ID',
    'IAM_KEYCLOAK_HUMAN_LOGIN_ISSUER',
    'IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_ID',
    'IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_SECRET',
    'IAM_KEYCLOAK_HUMAN_LOGIN_AUTHORIZATION_ENDPOINT',
    'IAM_KEYCLOAK_HUMAN_LOGIN_TOKEN_ENDPOINT',
    'IAM_KEYCLOAK_HUMAN_LOGIN_JWKS_URI',
    'IAM_KEYCLOAK_HUMAN_LOGIN_REDIRECT_URI',
    'IAM_KEYCLOAK_HUMAN_LOGIN_CLOCK_UNCERTAINTY_MS',
    'IAM_KEYCLOAK_HUMAN_LOGIN_ALLOW_INSECURE_LOCALHOST',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_CONNECTION_ID',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_ISSUER',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_ID',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_SECRET',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_AUTHORIZATION_ENDPOINT',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_TOKEN_ENDPOINT',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_JWKS_URI',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_REDIRECT_URI',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_SIGNED_IN_PATH',
    'IAM_KEYCLOAK_OPERATOR_LOGIN_ALLOW_INSECURE_LOCALHOST',
    'IAM_KEYCLOAK_MACHINE_ISSUER',
    'IAM_KEYCLOAK_MACHINE_TOKEN_ENDPOINT',
    'IAM_KEYCLOAK_MACHINE_JWKS_URI',
    'IAM_KEYCLOAK_MACHINE_ALLOW_INSECURE_LOCALHOST',
    'IAM_HUMAN_HTTP_PUBLIC_ORIGIN',
    'IAM_HUMAN_HTTP_SELECTION_PATH',
    'IAM_HUMAN_HTTP_SIGNED_IN_PATH',
    'IAM_CUSTOMER_ACCESS_TOKEN_ISSUER',
    'IAM_CUSTOMER_ACCESS_TOKEN_AUDIENCE',
    'IAM_CUSTOMER_ACCESS_TOKEN_KEY_ID',
    'IAM_CUSTOMER_ACCESS_TOKEN_PRIVATE_KEY_FILE',
    'IAM_CUSTOMER_ACCESS_TOKEN_VERIFICATION_JWKS_FILE',
    'IAM_CUSTOMER_ACCESS_TOKEN_RUNTIME_CONFIGURATION_FILE',
    'IAM_OPERATOR_ACCESS_TOKEN_AUDIENCE',
    'IAM_SESSION_CLEANUP_INTERVAL_SECONDS',
    'IAM_SESSION_CLEANUP_RETENTION',
    'IAM_AUDIT_CLEANUP_INTERVAL_SECONDS',
] as const;

describe('AppModule human HTTP transport composition', () => {
    const composeWith = async (environment: Record<string, string>): Promise<TestingModule> => {
        const directory = mkdtempSync(join(tmpdir(), 'iam-human-http-'));
        const originalEnvironment = new Map(CONFIGURATION_KEYS.map(key => [key, process.env[key]]));

        try {
            for (const key of CONFIGURATION_KEYS) {
                delete process.env[key];
            }

            Object.assign(process.env, environment);

            return await Test.createTestingModule({ imports: [AppModule] })
                .overrideProvider(IAM_DI_TOKENS.SQLITE_DATABASE_PATH)
                .useValue(join(directory, 'iam.sqlite'))
                .compile();
        } finally {
            for (const [key, value] of originalEnvironment) {
                if (value === undefined) {
                    delete process.env[key];
                } else {
                    process.env[key] = value;
                }
            }
        }
    };

    it('refuses to start with a partial account status synchronization configuration', async () => {
        await expect(composeWith({ IAM_KEYCLOAK_STATUS_ISSUER: 'https://keycloak.example.test/realms/iam' })).rejects.toThrow(
            'The Keycloak account status synchronization configuration is invalid.'
        );
    });

    it('seeds the Organization projection from the fake snapshot only when explicitly enabled', async () => {
        const seededCustomers = async (environment: Record<string, string>) => {
            const testingModule = await composeWith(environment);

            try {
                await testingModule.init();

                return testingModule
                    .get(IAM_DI_TOKENS.SQLITE_RUNTIME)
                    .runInTransaction((tx: IamTransactionPort) => [
                        ...['1000000001', '1000000002'].map(id => tx.organizationProjection.findCustomer(id as never)?.status),
                        tx.organizationSync.findCheckpoint('fake-organization')?.watermark,
                    ]);
            } finally {
                await testingModule.close();
            }
        };

        expect(await seededCustomers({})).toEqual([undefined, undefined, undefined]);
        expect(await seededCustomers({ IAM_ORGANIZATION_FAKE_BOOTSTRAP: 'false' })).toEqual([undefined, undefined, undefined]);
        // Seeded through the snapshot resynchronization: the checkpoint records the fake dataset's revision.
        expect(await seededCustomers({ IAM_ORGANIZATION_FAKE_BOOTSTRAP: 'true' })).toEqual(['active', 'active', 1]);
        await expect(composeWith({ IAM_ORGANIZATION_FAKE_BOOTSTRAP: 'yes' })).rejects.toThrow(
            'The Organization fake bootstrap configuration is invalid.'
        );
    });

    it('composes the session cleanup by default and refuses an out-of-policy retention or interval', async () => {
        const testingModule = await composeWith({});

        try {
            expect(testingModule.get(IAM_DI_TOKENS.SESSION_RETENTION_CLEANUP)).toBeDefined();
            expect(testingModule.get(SessionRetentionCleanupScheduler)).toBeInstanceOf(SessionRetentionCleanupScheduler);
        } finally {
            await testingModule.close();
        }

        const audit = await composeWith({});

        try {
            expect(audit.get(AuditRetentionCleanupScheduler)).toBeInstanceOf(AuditRetentionCleanupScheduler);
            expect(audit.get(IAM_DI_TOKENS.MAINTENANCE_WORKER_ID)).toMatch(/^[0-9a-f-]{36}$/);
            expect(audit.get(IAM_DI_TOKENS.MAINTENANCE_LEASES).tryAcquire('probe', 'worker', 1_000, 10)).toBe(true);
        } finally {
            await audit.close();
        }

        await expect(composeWith({ IAM_AUDIT_CLEANUP_INTERVAL_SECONDS: '5' })).rejects.toThrow(
            'The audit cleanup configuration is invalid.'
        );
        await expect(composeWith({ IAM_SESSION_CLEANUP_RETENTION: 'PT1H' })).rejects.toThrow('SESSION_CLEANUP_RETENTION');
        await expect(composeWith({ IAM_SESSION_CLEANUP_RETENTION: 'P1M' })).rejects.toThrow('SESSION_CLEANUP_RETENTION');
        await expect(composeWith({ IAM_SESSION_CLEANUP_INTERVAL_SECONDS: '5' })).rejects.toThrow(
            'The session cleanup configuration is invalid.'
        );
    });

    it('leaves the HTTP configuration and every selection service unset without configuration', async () => {
        const testingModule = await composeWith({});

        try {
            expect(testingModule.get(IAM_DI_TOKENS.HUMAN_HTTP_CONFIGURATION)).toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.PROVIDER_ACCOUNT_STATUS_SYNCHRONIZER)).toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.PLATFORM_OPERATOR_AUTHORIZER)).toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.OPERATOR_ACCESS_TOKEN_SIGNER)).toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.OPERATOR_ACCESS_TOKEN_VERIFIER)).toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.KEYCLOAK_OPERATOR_LOGIN_FLOW)).toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.OPERATOR_LOGIN_SIGNED_IN_PATH)).toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.PLATFORM_OPERATOR_MANAGER)).toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.OPERATOR_SESSION_CREATOR)).toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.OPERATOR_SESSION_REFRESHER)).toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.OPERATOR_SESSION_LOGOUT)).toBeNull();
            expect(testingModule.get(ProviderAccountStatusSynchronizationScheduler)).toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.CUSTOMER_SELECTION_LISTER)).toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.CUSTOMER_SELECTION_CONFIRMER)).toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.CUSTOMER_SELECTION_CANCELLER)).toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.CUSTOMER_SESSION_REFRESHER)).toBeNull();
        } finally {
            await testingModule.close();
        }
    });

    describe('operator login', () => {
        const OPERATOR_LOGIN_ENVIRONMENT = {
            IAM_KEYCLOAK_OPERATOR_LOGIN_CONNECTION_ID: 'keycloak-operator-login',
            IAM_KEYCLOAK_OPERATOR_LOGIN_ISSUER: 'https://keycloak.example.test/realms/operators',
            IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_ID: 'synthetic-operator-client',
            IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_SECRET: 'synthetic-operator-client-secret',
            IAM_KEYCLOAK_OPERATOR_LOGIN_AUTHORIZATION_ENDPOINT:
                'https://keycloak.example.test/realms/operators/protocol/openid-connect/auth',
            IAM_KEYCLOAK_OPERATOR_LOGIN_TOKEN_ENDPOINT:
                'https://keycloak.example.test/realms/operators/protocol/openid-connect/token',
            IAM_KEYCLOAK_OPERATOR_LOGIN_JWKS_URI:
                'https://keycloak.example.test/realms/operators/protocol/openid-connect/certs',
            IAM_KEYCLOAK_OPERATOR_LOGIN_REDIRECT_URI: 'https://iam.example.test/operator/auth/login/callback',
            IAM_KEYCLOAK_OPERATOR_LOGIN_SIGNED_IN_PATH: '/operator-console',
        };
        const HTTP_ENVIRONMENT = {
            IAM_HUMAN_HTTP_PUBLIC_ORIGIN: 'https://iam.example.test',
            IAM_HUMAN_HTTP_SELECTION_PATH: '/select-customer',
            IAM_HUMAN_HTTP_SIGNED_IN_PATH: '/',
        };

        it('refuses to start when the operator login lacks the operator token signer and the provider clock bound', async () => {
            await expect(composeWith({ ...HTTP_ENVIRONMENT, ...OPERATOR_LOGIN_ENVIRONMENT })).rejects.toThrow(
                'Configured Keycloak operator login requires'
            );
        });

        it('refuses to start when the operator callback is not served by the configured public origin', async () => {
            await expect(
                composeWith({
                    ...HTTP_ENVIRONMENT,
                    ...OPERATOR_LOGIN_ENVIRONMENT,
                    IAM_KEYCLOAK_OPERATOR_LOGIN_REDIRECT_URI: 'https://other.example.test/operator/auth/login/callback',
                })
            ).rejects.toThrow('The Keycloak operator-login configuration is invalid.');
        });
    });

    it('opens no gRPC port without configuration and refuses a configuration it cannot back or trust', async () => {
        const directory = mkdtempSync(join(tmpdir(), 'iam-grpc-module-'));

        try {
            const off = await composeWith({});

            try {
                expect(off.get(IamAuthorizationGrpcServer)).toBeNull();
            } finally {
                await off.close();
            }

            const broken = join(directory, 'grpc.json');

            writeFileSync(broken, '{}', { mode: 0o600 });
            await expect(composeWith({ IAM_GRPC_CONFIGURATION_FILE: broken })).rejects.toThrow('The IAM gRPC configuration is invalid.');

            // A valid manifest without the customer session services must not leave a half-composed transport.
            const server = createSelfSignedTestCertificate({ commonName: 'iam', dnsNames: ['localhost'] });
            const caller = createSelfSignedTestCertificate({ commonName: 'crm' });
            const write = (name: string, content: string): string => {
                const path = join(directory, name);

                writeFileSync(path, content, { mode: 0o600 });

                return path;
            };
            const valid = write(
                'valid.json',
                JSON.stringify({
                    version: 1,
                    serverCertificateFile: write('server.pem', server.certificatePem),
                    serverPrivateKeyFile: write('server.key', server.privateKeyPem),
                    callers: [
                        {
                            bcId: 'crm',
                            certificateFiles: [write('crm.pem', caller.certificatePem)],
                            methods: ['CheckPermission'],
                            permissionNamespaces: ['crm'],
                        },
                    ],
                })
            );

            await expect(composeWith({ IAM_GRPC_CONFIGURATION_FILE: valid })).rejects.toThrow(
                'The IAM gRPC transport requires the customer session configuration.'
            );
        } finally {
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('loads the HTTP configuration on its own without enabling any login service', async () => {
        const testingModule = await composeWith({
            IAM_HUMAN_HTTP_PUBLIC_ORIGIN: 'https://iam.example.test',
            IAM_HUMAN_HTTP_SELECTION_PATH: '/select-customer',
            IAM_HUMAN_HTTP_SIGNED_IN_PATH: '/',
        });

        try {
            expect(testingModule.get(IAM_DI_TOKENS.HUMAN_HTTP_CONFIGURATION)).toEqual({
                publicOrigin: 'https://iam.example.test',
                selectionPath: '/select-customer',
                signedInPath: '/',
            });
            expect(testingModule.get(IAM_DI_TOKENS.KEYCLOAK_HUMAN_LOGIN_FLOW)).toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.CUSTOMER_SELECTION_CONFIRMER)).toBeNull();
        } finally {
            await testingModule.close();
        }
    });
});

describe('AppModule ordinary human-login composition', () => {
    it('keeps the ordinary login flow internal and exposes only the login, customer-selection, session-lifecycle and admin-read controllers', () => {
        const controllers = Reflect.getMetadata(MODULE_METADATA.CONTROLLERS, AppModule);
        const exportedProviders = Reflect.getMetadata(MODULE_METADATA.EXPORTS, AppModule) ?? [];

        expect(controllers).toEqual([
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
        ]);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.KEYCLOAK_HUMAN_LOGIN_FLOW);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MACHINE_TOKEN_ISSUANCE_FLOW);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MACHINE_TOKEN_DENIAL_RECORDER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_VERIFIER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_AUTHENTICATOR);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.CUSTOMER_OPERATION_AUTHORIZER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.PLATFORM_OPERATOR_AUTHORIZER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.OPERATOR_ACCESS_TOKEN_SIGNER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.OPERATOR_ACCESS_TOKEN_VERIFIER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.KEYCLOAK_OPERATOR_LOGIN_FLOW);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.OPERATOR_LOGIN_SIGNED_IN_PATH);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.PLATFORM_OPERATOR_MANAGER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.PLATFORM_OPERATOR_LISTER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.PERMISSION_CATALOG_READER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.ORGANIZATION_EVENT_APPLIER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.PLATFORM_OPERATOR_BINDING_AUDIT_EVENTS);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.SESSION_RETENTION_CLEANUP);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MAINTENANCE_LEASES);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MAINTENANCE_WORKER_ID);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.SESSION_RETENTION_MAINTENANCE);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.OPERATOR_SESSION_CREATOR);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.OPERATOR_SESSION_REFRESHER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.OPERATOR_SESSION_LOGOUT);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.OPERATOR_SESSION_AUDIT_EVENTS);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.ROLE_MANAGEMENT_AUDIT_EVENTS);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.PERMISSION_CATALOG_REVOKER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MACHINE_OPERATION_AUTHORIZER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.ROLE_MANAGER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.HUMAN_HTTP_CONFIGURATION);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.CUSTOMER_SELECTION_LISTER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.CUSTOMER_SELECTION_CONFIRMER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.CUSTOMER_SELECTION_CANCELLER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.ROLE_PERMISSION_MANAGER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.ROLE_ASSIGNMENT_MANAGER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MACHINE_PRINCIPAL_CREATOR);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MACHINE_BINDING_ADDER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MACHINE_BINDING_RETIRER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MACHINE_PRINCIPAL_READER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.CUSTOMER_IAM_ADMIN_PROVISIONER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.OPERATOR_USER_PROVISIONER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.OPERATOR_CUSTOMER_MEMBERSHIP_CREATOR);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.OPERATOR_TENANT_MEMBERSHIP_CREATOR);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.USER_ROLE_ASSIGNMENT_REMOVER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.USER_ROLE_ASSIGNER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.CUSTOMER_SESSION_SWITCHER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.CUSTOMER_SESSION_REFRESHER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.CUSTOMER_ROLE_LISTER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.CUSTOMER_MEMBERSHIP_LISTER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.ROLE_ASSIGNMENT_LISTER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.CUSTOMER_ROLE_READER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MEMBERSHIP_LABEL_SETTER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MEMBERSHIP_STATUS_SETTER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.USER_STATUS_MANAGER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.PROVIDER_ACCOUNT_STATUS_SYNCHRONIZER);
        expect(exportedProviders).not.toContain(ProviderAccountStatusSynchronizationScheduler);
        expect(exportedProviders).not.toContain(LogoutCustomerSessionService);
        expect(exportedProviders).not.toContain(ReloadCustomerAccessTokenRuntimeConfigurationService);
        expect(exportedProviders).not.toContain(ResolveMachinePrincipalService);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MACHINE_CLIENT_CREDENTIALS_AUTHENTICATOR);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MACHINE_CLIENT_CREDENTIALS_FLOW);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MACHINE_ACCESS_TOKEN_SIGNER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MACHINE_ACCESS_TOKEN_VERIFIER);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MACHINE_TOKEN_ISSUANCE_FLOW);
        expect(exportedProviders).not.toContain(IAM_DI_TOKENS.MACHINE_ACCESS_TOKEN_AUTHENTICATOR);

        const providers = Reflect.getMetadata(MODULE_METADATA.PROVIDERS, AppModule) as readonly unknown[];
        expect(providers).toContainEqual(expect.objectContaining({ provide: ResolveMachinePrincipalService }));
        expect(providers).toContainEqual(
            expect.objectContaining({ provide: IAM_DI_TOKENS.MACHINE_CLIENT_CREDENTIALS_AUTHENTICATOR })
        );
        expect(providers).toContainEqual(
            expect.objectContaining({ provide: IAM_DI_TOKENS.MACHINE_CLIENT_CREDENTIALS_FLOW })
        );
        expect(providers).toContainEqual(
            expect.objectContaining({ provide: IAM_DI_TOKENS.MACHINE_ACCESS_TOKEN_SIGNER })
        );
        expect(providers).toContainEqual(
            expect.objectContaining({ provide: IAM_DI_TOKENS.MACHINE_ACCESS_TOKEN_VERIFIER })
        );
        expect(providers).toContainEqual(
            expect.objectContaining({ provide: IAM_DI_TOKENS.MACHINE_TOKEN_ISSUANCE_FLOW })
        );
        expect(providers).toContainEqual(
            expect.objectContaining({ provide: IAM_DI_TOKENS.MACHINE_TOKEN_SCOPE_POLICY })
        );
    });

    it('completes a synthetic OIDC login through context, session, refresh, and a verifiable IAM token', async () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-human-login-module-'));
        const keyFile = join(directory, 'human-login-signing-key.pem');
        const verificationJwksFile = join(directory, 'iam-verification-jwks-v1.json');
        const runtimeConfigurationFile = join(directory, 'iam-token-runtime.json');
        const keyPair = generateKeyPairSync('rsa', { modulusLength: 2_048 });
        const providerKeys = generateKeyPairSync('rsa', { modulusLength: 2_048 });
        writeFileSync(keyFile, keyPair.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
        chmodSync(keyFile, 0o600);
        const signingPublicJwk = keyPair.publicKey.export({ format: 'jwk' });
        writeFileSync(
            verificationJwksFile,
            JSON.stringify({
                keys: [
                    {
                        kty: signingPublicJwk.kty,
                        kid: IAM_KEY_ID,
                        use: 'sig',
                        alg: 'RS256',
                        n: signingPublicJwk.n,
                        e: signingPublicJwk.e,
                    },
                ],
            }),
            { mode: 0o600 }
        );
        writeFileSync(
            runtimeConfigurationFile,
            JSON.stringify({
                issuer: IAM_ISSUER,
                audience: IAM_AUDIENCE,
                keyId: IAM_KEY_ID,
                privateKeyFile: keyFile,
                verificationJwksFile,
                operatorAudience: 'synthetic-iam-operator',
            }),
            { mode: 0o600 }
        );
        const databaseFile = join(directory, 'iam.sqlite');
        const issuerJwk = {
            ...providerKeys.publicKey.export({ format: 'jwk' }),
            use: 'sig',
            alg: 'RS256',
            kid: 'synthetic-keycloak-signing-key',
        };

        const originalEnvironment = new Map(CONFIGURATION_KEYS.map(key => [key, process.env[key]]));
        const originalFetch = globalThis.fetch;
        const existingSighupListeners = new Set(process.listeners('SIGHUP'));
        const stderrWrite = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
        let testingModule: TestingModule | undefined;
        let currentNonce: string | undefined;
        let tokenEndpointCalls = 0;
        let jwksEndpointCalls = 0;

        const syntheticFetch: typeof fetch = async (input, init) => {
            const url = input instanceof URL ? input : new URL(typeof input === 'string' ? input : input.url);

            if (url.href === HUMAN_TOKEN_ENDPOINT) {
                tokenEndpointCalls += 1;

                if (currentNonce === undefined) {
                    return new Response(null, { status: 400 });
                }

                const issuedAt = Math.floor(Date.now() / 1_000);
                const idToken = await new SignJWT({
                    nonce: currentNonce,
                    auth_time: issuedAt,
                    amr: [KEYCLOAK_WEBAUTHN_UV_AMR],
                })
                    .setProtectedHeader({ alg: 'RS256', kid: issuerJwk.kid, typ: 'JWT' })
                    .setIssuer(HUMAN_ISSUER)
                    .setAudience(HUMAN_CLIENT_ID)
                    .setSubject(SUBJECT)
                    .setIssuedAt(issuedAt)
                    .setExpirationTime(issuedAt + 300)
                    .sign(providerKeys.privateKey);

                return new Response(JSON.stringify({ id_token: idToken }), {
                    status: 200,
                    headers: { 'content-type': 'application/json' },
                });
            }

            if (url.href === HUMAN_JWKS_URI) {
                jwksEndpointCalls += 1;

                return new Response(JSON.stringify({ keys: [issuerJwk] }), {
                    status: 200,
                    headers: { 'content-type': 'application/json', 'cache-control': 'max-age=300' },
                });
            }

            return new Response(null, { status: 404 });
        };

        try {
            for (const key of CONFIGURATION_KEYS) {
                delete process.env[key];
            }

            Object.assign(process.env, {
                IAM_KEYCLOAK_HUMAN_LOGIN_CONNECTION_ID: 'keycloak-human-login',
                IAM_KEYCLOAK_HUMAN_LOGIN_ISSUER: HUMAN_ISSUER,
                IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_ID: HUMAN_CLIENT_ID,
                IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_SECRET: 'synthetic-human-client-secret',
                IAM_KEYCLOAK_HUMAN_LOGIN_AUTHORIZATION_ENDPOINT:
                    'https://keycloak.example.test/realms/iam/protocol/openid-connect/auth',
                IAM_KEYCLOAK_HUMAN_LOGIN_TOKEN_ENDPOINT: HUMAN_TOKEN_ENDPOINT,
                IAM_KEYCLOAK_HUMAN_LOGIN_JWKS_URI: HUMAN_JWKS_URI,
                IAM_KEYCLOAK_HUMAN_LOGIN_REDIRECT_URI: HUMAN_REDIRECT_URI,
                IAM_KEYCLOAK_HUMAN_LOGIN_CLOCK_UNCERTAINTY_MS: '1000',
                IAM_CUSTOMER_ACCESS_TOKEN_RUNTIME_CONFIGURATION_FILE: runtimeConfigurationFile,
                IAM_KEYCLOAK_STATUS_ISSUER: 'https://keycloak.example.test/realms/iam',
                IAM_KEYCLOAK_STATUS_CLIENT_ID: 'synthetic-status-reader',
                IAM_KEYCLOAK_STATUS_CLIENT_SECRET: 'synthetic-status-reader-secret',
            });

            const grpcServer = createSelfSignedTestCertificate({ commonName: 'iam', dnsNames: ['localhost'] });
            const grpcCrm = createSelfSignedTestCertificate({ commonName: 'crm' });
            const grpcPort = await freePort();
            const grpcFile = (name: string, content: string): string => {
                const path = join(directory, name);

                writeFileSync(path, content, { mode: 0o600 });

                return path;
            };
            const grpcConfigurationFile = grpcFile(
                'grpc.json',
                JSON.stringify({
                    version: 1,
                    listen: { host: '127.0.0.1', port: grpcPort },
                    serverCertificateFile: grpcFile('grpc-server.pem', grpcServer.certificatePem),
                    serverPrivateKeyFile: grpcFile('grpc-server.key', grpcServer.privateKeyPem),
                    callers: [
                        {
                            bcId: 'crm',
                            certificateFiles: [grpcFile('grpc-crm.pem', grpcCrm.certificatePem)],
                            methods: ['IntrospectSession', 'CheckPermission', 'CheckMachinePermission'],
                            permissionNamespaces: ['crm', 'orders'],
                            machineResource: 'https://api.example.test/orders',
                        },
                    ],
                })
            );

            process.env.IAM_GRPC_CONFIGURATION_FILE = grpcConfigurationFile;
            globalThis.fetch = syntheticFetch;
            testingModule = await Test.createTestingModule({ imports: [AppModule] })
                .overrideProvider(IAM_DI_TOKENS.SQLITE_DATABASE_PATH)
                .useValue(databaseFile)
                .compile();
            await testingModule.init();
            const runtimeReloadSignal = process.listeners('SIGHUP').find(listener => !existingSighupListeners.has(listener));
            expect(runtimeReloadSignal).toBeDefined();

            const loginFlow = testingModule.get<KeycloakHumanLoginFlowPort | null>(IAM_DI_TOKENS.KEYCLOAK_HUMAN_LOGIN_FLOW);
            const authenticator = testingModule.get<AuthenticateCustomerAccessTokenService | null>(
                IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_AUTHENTICATOR
            );
            const authorizer = testingModule.get<AuthorizeCustomerOperationService | null>(
                IAM_DI_TOKENS.CUSTOMER_OPERATION_AUTHORIZER
            );
            const catalogRevoker = testingModule.get<RevokePermissionCatalogApprovalService | null>(
                IAM_DI_TOKENS.PERMISSION_CATALOG_REVOKER
            );
            const roleManager = testingModule.get<ManageRolesService | null>(IAM_DI_TOKENS.ROLE_MANAGER);
            const rolePermissionManager = testingModule.get<ManageRolePermissionsService | null>(
                IAM_DI_TOKENS.ROLE_PERMISSION_MANAGER
            );
            const roleAssignmentManager = testingModule.get<ManageRoleAssignmentsService | null>(
                IAM_DI_TOKENS.ROLE_ASSIGNMENT_MANAGER
            );
            const machinePrincipalCreator = testingModule.get<CreateMachinePrincipalService | null>(
                IAM_DI_TOKENS.MACHINE_PRINCIPAL_CREATOR
            );
            const machineBindingAdder = testingModule.get<AddMachineClientBindingService | null>(IAM_DI_TOKENS.MACHINE_BINDING_ADDER);
            const machineBindingRetirer = testingModule.get<RetireMachineClientBindingService | null>(
                IAM_DI_TOKENS.MACHINE_BINDING_RETIRER
            );
            const machinePrincipalRetirer = testingModule.get<RetireMachinePrincipalService | null>(
                IAM_DI_TOKENS.MACHINE_PRINCIPAL_RETIRER
            );
            const adminProvisioner = testingModule.get(IAM_DI_TOKENS.CUSTOMER_IAM_ADMIN_PROVISIONER);
            const userStatusManager = testingModule.get(IAM_DI_TOKENS.USER_STATUS_MANAGER);
            const operatorUserProvisioner = testingModule.get<ProvisionUserByOperatorService | null>(IAM_DI_TOKENS.OPERATOR_USER_PROVISIONER);
            const operatorCustomerMemberships = testingModule.get<CreateCustomerMembershipByOperatorService | null>(
                IAM_DI_TOKENS.OPERATOR_CUSTOMER_MEMBERSHIP_CREATOR
            );
            const operatorTenantMemberships = testingModule.get<CreateTenantMembershipByOperatorService | null>(
                IAM_DI_TOKENS.OPERATOR_TENANT_MEMBERSHIP_CREATOR
            );
            const authenticationConfigurationManager = testingModule.get<ManageAuthenticationConfigurationService | null>(
                IAM_DI_TOKENS.AUTHENTICATION_CONFIGURATION_MANAGER
            );
            const machineSigner = testingModule.get<MachineAccessTokenSignerPort | null>(
                IAM_DI_TOKENS.MACHINE_ACCESS_TOKEN_SIGNER
            );
            const machineVerifier = testingModule.get<MachineAccessTokenVerifierPort | null>(
                IAM_DI_TOKENS.MACHINE_ACCESS_TOKEN_VERIFIER
            );
            const machineTokenIssuance = testingModule.get(IAM_DI_TOKENS.MACHINE_TOKEN_ISSUANCE_FLOW);
            const machineTokenAuthenticator = testingModule.get(IAM_DI_TOKENS.MACHINE_ACCESS_TOKEN_AUTHENTICATOR);
            const machineOperationAuthorizer = testingModule.get<AuthorizeMachineOperationService | null>(
                IAM_DI_TOKENS.MACHINE_OPERATION_AUTHORIZER
            );
            const machineScopePolicy = testingModule.get<MachineTokenScopePolicyPort>(IAM_DI_TOKENS.MACHINE_TOKEN_SCOPE_POLICY);
            const reloadConfiguration = testingModule.get<ReloadCustomerAccessTokenRuntimeConfigurationService | null>(
                ReloadCustomerAccessTokenRuntimeConfigurationService
            );

            const sessionRefresher = testingModule.get(IAM_DI_TOKENS.CUSTOMER_SESSION_REFRESHER);

            expect(loginFlow).not.toBeNull();
            expect(sessionRefresher).not.toBeNull();
            expect(authenticationConfigurationManager).toBeInstanceOf(ManageAuthenticationConfigurationService);
            expect(authenticator).not.toBeNull();
            expect(authorizer).not.toBeNull();
            expect(catalogRevoker).not.toBeNull();
            expect(roleManager).not.toBeNull();
            expect(rolePermissionManager).not.toBeNull();
            expect(roleAssignmentManager).not.toBeNull();
            expect(adminProvisioner).not.toBeNull();
            expect(userStatusManager).not.toBeNull();
            expect(operatorUserProvisioner).not.toBeNull();
            expect(operatorCustomerMemberships).not.toBeNull();
            expect(operatorTenantMemberships).not.toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.PLATFORM_OPERATOR_AUTHORIZER)).not.toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.OPERATOR_ACCESS_TOKEN_SIGNER)).not.toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.OPERATOR_ACCESS_TOKEN_VERIFIER)).not.toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.OPERATOR_SESSION_CREATOR)).not.toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.OPERATOR_SESSION_REFRESHER)).not.toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.OPERATOR_SESSION_LOGOUT)).not.toBeNull();
            expect(testingModule.get(IAM_DI_TOKENS.PROVIDER_ACCOUNT_STATUS_SYNCHRONIZER)).not.toBeNull();
            expect(testingModule.get(ProviderAccountStatusSynchronizationScheduler)).not.toBeNull();
            expect(machineSigner).not.toBeNull();
            expect(machineVerifier).not.toBeNull();
            expect(machineTokenIssuance).toBeNull();
            expect(machineTokenAuthenticator).not.toBeNull();
            expect(machineOperationAuthorizer).not.toBeNull();
            expect(machineScopePolicy).toBeDefined();
            expect(reloadConfiguration).not.toBeNull();

            seedEligibleIdentity(databaseFile);
            const authorization = loginFlow!.startAuthorization();
            const authorizationUrl = new URL(authorization.authorizationUrl);
            currentNonce = authorizationUrl.searchParams.get('nonce') ?? undefined;

            expect(authorizationUrl.searchParams.get('code_challenge_method')).toBe('S256');
            expect(authorizationUrl.searchParams.get('client_id') === HUMAN_CLIENT_ID).toBe(true);
            expect(authorizationUrl.searchParams.get('redirect_uri') === HUMAN_REDIRECT_URI).toBe(true);
            expect(authorizationUrl.searchParams.get('prompt') === 'login').toBe(true);
            expect(authorizationUrl.searchParams.get('max_age') === '0').toBe(true);
            expect(/^[A-Za-z0-9_-]{43}$/.test(authorizationUrl.searchParams.get('state') ?? '')).toBe(true);
            expect(authorization.authorizationUrl.includes(authorization.browserBindingToken)).toBe(false);

            const loginResult = await loginFlow!.completeLogin({
                callback: {
                    state: authorizationUrl.searchParams.get('state') ?? '',
                    browserBindingToken: authorization.browserBindingToken,
                    authorizationResponseIssuer: HUMAN_ISSUER,
                    code: 'synthetic-authorization-code',
                },
                auditContext: { origin: 'internal' },
            });

            if (loginResult.status !== 'confirmed') {
                throw new Error('The synthetic internal human login did not issue the IAM token.');
            }

            expect(tokenEndpointCalls).toBe(1);
            expect(jwksEndpointCalls).toBe(1);

            const authenticated = await authenticator!.execute({ accessToken: loginResult.value.accessToken });

            if (authenticated.status !== 'authenticated') {
                throw new Error('The issued synthetic IAM token did not match its committed session.');
            }

            expect(authenticated.principal).toMatchObject({
                userId: USER_ID,
                customerId: CUSTOMER_ID,
                sessionId: parseUuidV7(loginResult.value.sessionId),
            });

            // A verified provider login for a suspended User is refused and leaves one anonymous audit row (ADR-093).
            setUserStatus(databaseFile, 'suspended');
            const refusedAuthorization = loginFlow!.startAuthorization();
            const refusedUrl = new URL(refusedAuthorization.authorizationUrl);
            currentNonce = refusedUrl.searchParams.get('nonce') ?? undefined;
            await expect(
                loginFlow!.completeLogin({
                    callback: {
                        state: refusedUrl.searchParams.get('state') ?? '',
                        browserBindingToken: refusedAuthorization.browserBindingToken,
                        authorizationResponseIssuer: HUMAN_ISSUER,
                        code: 'synthetic-authorization-code-refused',
                    },
                    auditContext: { origin: 'http' },
                })
            ).rejects.toBeInstanceOf(KeycloakHumanLoginCallbackError);
            expect(readAuditRows(databaseFile, 'authentication.login_denied')).toEqual([
                {
                    reason_code: 'identity-unavailable',
                    origin: 'http',
                    actor_kind: 'system',
                    actor_id: 'iam',
                    subject_type: null,
                    customer_id: null,
                },
            ]);
            setUserStatus(databaseFile, 'active');

            // ADR-104: an authorization decision writes nothing, neither session activity nor audit.
            const writesBeforeDecisions = readDecisionSideEffects(databaseFile);

            // No catalog is imported in this fixture, so the wired decision must fail closed after authenticating.
            await expect(
                authorizer!.execute({
                    accessToken: loginResult.value.accessToken,
                    permissionId: 'crm:contact.read',
                    target: { kind: 'customer' },
                    requireRecentProof: false,
                })
            ).resolves.toEqual({ status: 'denied', reason: 'permission-unknown' });
            await authorizer!.execute({
                accessToken: loginResult.value.accessToken,
                permissionId: 'crm:contact.read',
                target: { kind: 'customer' },
                requireRecentProof: false,
            });
            expect(readDecisionSideEffects(databaseFile)).toEqual(writesBeforeDecisions);

            // ADR-099: the composed gRPC transport decides with the same services over real mutual TLS.
            const grpcBoundPort = testingModule.get(IamAuthorizationGrpcServer).port;
            const openGrpcClient = () =>
                new (loadIamAuthorizationClient())(
                    `127.0.0.1:${grpcBoundPort}`,
                    ChannelCredentials.createSsl(
                        Buffer.from(grpcServer.certificatePem),
                        Buffer.from(grpcCrm.privateKeyPem),
                        Buffer.from(grpcCrm.certificatePem)
                    ),
                    { 'grpc.ssl_target_name_override': 'localhost' }
                );
            const callGrpc = (client: ReturnType<typeof openGrpcClient>, method: string, body: Record<string, unknown>) =>
                new Promise<{ error: ServiceError | null; response: Record<string, unknown> | undefined }>(resolve => {
                    (client as unknown as Record<string, (...args: unknown[]) => void>)[method]!(
                        body,
                        { deadline: Date.now() + 5_000 },
                        (error: ServiceError | null, response?: Record<string, unknown>) => resolve({ error, response })
                    );
                });
            const grpcClient = openGrpcClient();
            const grpcCall = (method: string, body: Record<string, unknown>) => callGrpc(grpcClient, method, body);

            try {
                expect((await grpcCall('IntrospectSession', { userAccessToken: loginResult.value.accessToken })).response).toMatchObject({
                    active: true,
                    principal: { userId: USER_ID, customerId: CUSTOMER_ID, sessionId: loginResult.value.sessionId },
                });
                expect((await grpcCall('IntrospectSession', { userAccessToken: 'not-a-token' })).response).toMatchObject({ active: false });
                // The same fail-closed answer as the in-process decision above: no catalog is imported.
                expect(
                    (
                        await grpcCall('CheckPermission', {
                            userAccessToken: loginResult.value.accessToken,
                            permissionId: 'crm:contact.read',
                            target: { customer: {} },
                        })
                    ).response
                ).toMatchObject({ outcome: 'OUTCOME_DENIED', reason: 'DENIAL_REASON_PERMISSION_UNKNOWN' });
                // Not in the BC's allowlist: refused before any decision, with a status and no body.
                expect(
                    (await grpcCall('CheckPermissions', { userAccessToken: loginResult.value.accessToken, permissionIds: ['crm:contact.read'], target: { customer: {} } }))
                        .error?.code
                ).toBe(grpcStatus.PERMISSION_DENIED);
            } finally {
                grpcClient.close();
            }

            // The synthetic user is not a platform operator, so every wired role-management use case must refuse it.
            expect(
                catalogRevoker!.execute({
                    customerId: CUSTOMER_ID,
                    catalogNamespace: 'crm',
                    authenticatedOperator: authenticated.principal,
                })
            ).toMatchObject({ status: 'denied', reasonCode: 'operator-not-authorized', auditPersisted: true });
            expect(
                roleManager!.createRole({
                    name: 'Synthetic role',
                    ownerScope: { kind: 'customer', customerId: CUSTOMER_ID },
                    authenticatedOperator: authenticated.principal,
                })
            ).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized', auditPersisted: true });
            expect(
                rolePermissionManager!.addPermission({
                    roleId: 'missing',
                    permissionId: 'crm:contact.read',
                    authenticatedOperator: authenticated.principal,
                })
            ).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            expect(
                roleAssignmentManager!.assignRole({
                    roleId: 'missing',
                    principal: { kind: 'user', userId: USER_ID },
                    authenticatedOperator: authenticated.principal,
                })
            ).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            expect(
                machinePrincipalCreator!.execute({
                    customerId: CUSTOMER_ID,
                    issuer: 'https://issuer.example.test/realm',
                    clientIdentifier: 'synthetic-client',
                    authenticatedOperator: authenticated.principal,
                })
            ).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized', auditPersisted: true });
            expect(
                machineBindingAdder!.execute({
                    servicePrincipalId: '018f47a2-7b3c-7def-8abc-1234567890ac',
                    issuer: 'https://issuer.example.test/realm',
                    clientIdentifier: 'synthetic-client',
                    authenticatedOperator: authenticated.principal,
                })
            ).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            expect(
                operatorUserProvisioner!.execute({
                    issuer: 'https://issuer.example.test/realm',
                    subject: 'synthetic-subject',
                    authenticatedOperator: authenticated.principal,
                })
            ).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized', auditPersisted: true });
            expect(
                operatorCustomerMemberships!.execute({
                    userId: USER_ID,
                    customerId: CUSTOMER_ID,
                    authenticatedOperator: authenticated.principal,
                })
            ).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            expect(
                operatorTenantMemberships!.execute({
                    userId: USER_ID,
                    customerId: CUSTOMER_ID,
                    tenantId: 'paris',
                    authenticatedOperator: authenticated.principal,
                })
            ).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            expect(
                machineBindingRetirer!.execute({
                    servicePrincipalId: '018f47a2-7b3c-7def-8abc-1234567890ac',
                    bindingId: '018f47a2-7b3c-7def-8abc-1234567890af',
                    authenticatedOperator: authenticated.principal,
                })
            ).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            expect(
                machinePrincipalRetirer!.execute({
                    servicePrincipalId: '018f47a2-7b3c-7def-8abc-1234567890ac',
                    authenticatedOperator: authenticated.principal,
                })
            ).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized', auditPersisted: true });

            const machineIssuedAt = parseUnixTimestampSeconds(Math.floor(Date.now() / 1_000));
            const machineResource = 'https://api.example.test/orders';
            const machineToken = await machineSigner!.issueMachineAccessToken({
                servicePrincipalId: parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890ac'),
                bindingId: parseMachineClientBindingId('018f47a2-7b3c-7def-8abc-1234567890af'),
                resource: machineResource,
                permissionIds: ['orders:order.read'],
                tokenId: parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890b0'),
                issuedAtSeconds: machineIssuedAt,
                notBeforeSeconds: machineIssuedAt,
                expiresAtSeconds: parseUnixTimestampSeconds(machineIssuedAt + 300),
            });
            await expect(
                machineVerifier!.verifyMachineAccessToken(machineToken, machineResource, machineIssuedAt)
            ).resolves.toMatchObject({
                servicePrincipalId: '018f47a2-7b3c-7def-8abc-1234567890ac',
                bindingId: '018f47a2-7b3c-7def-8abc-1234567890af',
                resource: machineResource,
            });

            // The token is genuine but no binding exists in this database, so the wired decision must fail closed.
            await expect(
                machineOperationAuthorizer!.execute({
                    accessToken: machineToken,
                    expectedResource: machineResource,
                    permissionId: 'orders:order.read',
                    target: { kind: 'customer' },
                })
            ).resolves.toEqual({ status: 'unauthenticated' });

            // ADR-100: the same genuine token reaches the same fail-closed answer over mutual TLS, with the audience
            // taken from the pinned BC entry; a token for another audience never gets further than that.
            const machineGrpcClient = openGrpcClient();

            try {
                for (const permissionId of ['orders:order.read', 'orders:order.write']) {
                    expect(
                        (await callGrpc(machineGrpcClient, 'CheckMachinePermission', { machineAccessToken: machineToken, permissionId, target: { customer: {} } }))
                            .response
                    ).toMatchObject({ outcome: 'OUTCOME_UNAUTHENTICATED' });
                }

                expect(
                    (await callGrpc(machineGrpcClient, 'CheckMachinePermission', { machineAccessToken: 'not-a-token', permissionId: 'orders:order.read', target: { customer: {} } }))
                        .response
                ).toMatchObject({ outcome: 'OUTCOME_UNAUTHENTICATED' });
                // A well-formed id outside the BC's namespaces is refused before the token is looked at.
                expect(
                    (await callGrpc(machineGrpcClient, 'CheckMachinePermission', { machineAccessToken: machineToken, permissionId: 'billing:invoice.read', target: { customer: {} } }))
                        .error?.code
                ).toBe(grpcStatus.PERMISSION_DENIED);
            } finally {
                machineGrpcClient.close();
            }

            const nextKeyPair = generateKeyPairSync('rsa', { modulusLength: 2_048 });
            const nextKeyFile = join(directory, 'human-login-signing-key-v2.pem');
            const overlapJwksFile = join(directory, 'iam-verification-jwks-v2-overlap.json');
            const nextPublicJwk = nextKeyPair.publicKey.export({ format: 'jwk' });
            writeFileSync(nextKeyFile, nextKeyPair.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
            chmodSync(nextKeyFile, 0o600);
            writeFileSync(
                overlapJwksFile,
                JSON.stringify({
                    keys: [
                        {
                            kty: signingPublicJwk.kty,
                            kid: IAM_KEY_ID,
                            use: 'sig',
                            alg: 'RS256',
                            n: signingPublicJwk.n,
                            e: signingPublicJwk.e,
                        },
                        {
                            kty: nextPublicJwk.kty,
                            kid: 'synthetic-iam-signing-key-v2',
                            use: 'sig',
                            alg: 'RS256',
                            n: nextPublicJwk.n,
                            e: nextPublicJwk.e,
                        },
                    ],
                }),
                { mode: 0o600 }
            );
            const activeManifest = join(directory, 'iam-token-runtime-next.json');
            writeFileSync(
                activeManifest,
                JSON.stringify({
                    issuer: IAM_ISSUER,
                    audience: IAM_AUDIENCE,
                    keyId: 'synthetic-iam-signing-key-v2',
                    privateKeyFile: nextKeyFile,
                    verificationJwksFile: overlapJwksFile,
                    operatorAudience: 'synthetic-iam-operator',
                }),
                { mode: 0o600 }
            );
            chmodSync(activeManifest, 0o600);
            renameSync(activeManifest, runtimeConfigurationFile);

            runtimeReloadSignal?.call(process, 'SIGHUP');
            expect(stderrWrite).toHaveBeenCalledExactlyOnceWith('IAM customer access-token runtime configuration reloaded.\n');
            await expect(authenticator!.execute({ accessToken: loginResult.value.accessToken })).resolves.toMatchObject({
                status: 'authenticated',
            });

            const signer = testingModule.get<CustomerAccessTokenPort | null>(IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_SIGNER);
            const nowSeconds = Math.floor(Date.now() / 1_000);
            const newAccessToken = await signer!.issueCustomerAccessToken({
                userId: USER_ID,
                sessionId: parseUuidV7(loginResult.value.sessionId),
                customerId: parseCustomerId(CUSTOMER_ID),
                userSecurityEpoch: 0,
                issuedAtSeconds: parseUnixTimestampSeconds(nowSeconds),
                notBeforeSeconds: parseUnixTimestampSeconds(nowSeconds),
                expiresAtSeconds: parseUnixTimestampSeconds(nowSeconds + 60),
            });
            expect(decodeProtectedHeader(newAccessToken).kid).toBe('synthetic-iam-signing-key-v2');
            await expect(authenticator!.execute({ accessToken: newAccessToken })).resolves.toMatchObject({
                status: 'authenticated',
            });

            const logout = testingModule.get<LogoutCustomerSessionService | null>(LogoutCustomerSessionService);
            expect(logout).not.toBeNull();
            await expect(
                logout!.execute({
                    accessToken: loginResult.value.accessToken,
                    auditContext: { origin: 'internal' },
                })
            ).resolves.toEqual({ status: 'logged-out' });
            await expect(authenticator!.execute({ accessToken: loginResult.value.accessToken })).resolves.toEqual({
                status: 'unauthenticated',
            });
            await expect(
                authorizer!.execute({
                    accessToken: loginResult.value.accessToken,
                    permissionId: 'crm:contact.read',
                    target: { kind: 'customer' },
                    requireRecentProof: false,
                })
            ).resolves.toEqual({ status: 'unauthenticated' });
        } finally {
            try {
                await testingModule?.close();
            } finally {
                globalThis.fetch = originalFetch;
                stderrWrite.mockRestore();

                for (const [key, value] of originalEnvironment) {
                    if (value === undefined) {
                        delete process.env[key];
                    } else {
                        process.env[key] = value;
                    }
                }

                rmSync(directory, { recursive: true, force: true });
            }
        }
    });
});

const freePort = (): Promise<number> =>
    new Promise((resolve, reject) => {
        const probe = createServer();

        probe.once('error', reject);
        probe.listen(0, '127.0.0.1', () => {
            const address = probe.address();

            probe.close(() => (typeof address === 'object' && address !== null ? resolve(address.port) : reject(new Error('No port.'))));
        });
    });

const setUserStatus = (filename: string, status: 'active' | 'suspended'): void => {
    const unitOfWork = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        unitOfWork.connectionForInfrastructure.prepare('UPDATE users SET status = ? WHERE user_id = ?').run(status, USER_ID);
    } finally {
        unitOfWork.close();
    }
};

/** Everything an authorization decision could write: audit/outbox rows and the session idle bookkeeping. */
const readDecisionSideEffects = (filename: string): unknown => {
    const unitOfWork = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        const connection = unitOfWork.connectionForInfrastructure;

        return {
            audit: connection.prepare('SELECT count(*) AS count FROM audit_events').get(),
            outbox: connection.prepare('SELECT count(*) AS count FROM outbox_events').get(),
            sessions: connection
                .prepare('SELECT session_id, last_activity_at_ms, idle_expires_at_ms, version FROM sessions ORDER BY session_id')
                .all(),
        };
    } finally {
        unitOfWork.close();
    }
};

const readAuditRows = (filename: string, action: string): unknown[] => {
    const unitOfWork = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        return unitOfWork.connectionForInfrastructure
            .prepare(
                'SELECT reason_code, origin, actor_kind, actor_id, subject_type, customer_id FROM audit_events WHERE action = ?'
            )
            .all(action);
    } finally {
        unitOfWork.close();
    }
};

const seedEligibleIdentity = (filename: string): void => {
    const seed = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        const connection = seed.connectionForInfrastructure;

        connection
            .prepare('INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?)')
            .run(USER_ID, 'active', 1, 1);
        connection
            .prepare('INSERT INTO external_identities (issuer, subject, user_id, created_at_ms) VALUES (?, ?, ?, ?)')
            .run(HUMAN_ISSUER, SUBJECT, USER_ID, 1);
        connection
            .prepare(
                'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
            )
            .run(CUSTOMER_ID, 'Synthetic Customer', 'active', 1, 1);
        connection
            .prepare(
                'INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
            )
            .run(USER_ID, CUSTOMER_ID, 'active', 1, 1);
        connection
            .prepare(
                'INSERT INTO customer_oidc_connection_approvals (customer_id, connection_id, issuer, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?)'
            )
            .run(CUSTOMER_ID, CONNECTION_ID, HUMAN_ISSUER, 'active', 1, 1);
        connection
            .prepare(
                'INSERT INTO customer_human_authentication_policies (customer_id, required_assurance_profile, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
            )
            .run(CUSTOMER_ID, 'webauthn_uv_v1', 'active', 1, 1);
    } finally {
        seed.close();
    }
};
