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

import type { AuditOutboxPort } from './AuditOutboxPort';
import type { UnitOfWorkPort } from './UnitOfWorkPort';
import type { CustomerId } from '../../domain/identifiers';
import type { CustomerMembership, TenantMembership } from '../../domain/memberships';
import type { TenantKey } from '../../domain/organization';
import type { OrganizationStatus } from '../../domain/organization';
import type { SessionRepositoryPort } from './SessionRepositoryPort';
import type { PlatformOperatorRepositoryPort } from './PlatformOperatorRepositoryPort';
import type { CustomerSelectionRepositoryPort } from './CustomerSelectionRepositoryPort';
import type { MachinePrincipalRepositoryPort } from './MachinePrincipalRepositoryPort';
import type { MachineTokenScopePolicyRepositoryPort } from './MachineTokenScopePolicyRepositoryPort';
import type { PermissionCatalogAdministrationRepositoryPort } from './PermissionCatalogAdministrationRepositoryPort';
import type { RoleRepositoryPort } from './RoleRepositoryPort';

/** Minimal write/read repository available only inside a local IAM transaction. */
export type MembershipRepositoryPort = {
    findCustomerStatus(customerId: CustomerId): OrganizationStatus | undefined;
    findTenantStatus(key: TenantKey): OrganizationStatus | undefined;
    findCustomerMembership(
        userId: string,
        customerId: CustomerId
    ): CustomerMembership<string> | undefined;
    findTenantMembership(userId: string, key: TenantKey): TenantMembership<string> | undefined;
    createCustomerMembership(membership: CustomerMembership<string>, createdAtMs: number): void;
    createTenantMembership(membership: TenantMembership<string>, createdAtMs: number): void;
};

export type UserStatus = 'active' | 'suspended' | 'deleted';
export type UserSecurityEpoch = number;

export type ExternalIdentityReference = {
    readonly issuer: string;
    readonly subject: string;
    readonly userId: string;
};

/** Transaction-scoped persistence for IAM Users and exact external identities. */
export type UserIdentityRepositoryPort = {
    findUserStatus(userId: string): UserStatus | undefined;
    findUserSecurityEpoch(userId: string): UserSecurityEpoch | undefined;
    /** Compare-and-increment the current active User epoch; returns the new epoch on success. */
    advanceUserSecurityEpoch(
        userId: string,
        expectedEpoch: UserSecurityEpoch,
        updatedAtMs: number
    ): UserSecurityEpoch | undefined;
    findUserIdByExternalIdentity(issuer: string, subject: string): string | undefined;
    createUser(userId: string, status: UserStatus, createdAtMs: number): void;
    bindExternalIdentity(identity: ExternalIdentityReference, createdAtMs: number): void;
};

/** Transaction-scoped application services available to write use cases. */
export type IamTransactionPort = {
    readonly auditOutbox: AuditOutboxPort;
    readonly identities: UserIdentityRepositoryPort;
    readonly memberships: MembershipRepositoryPort;
    readonly sessions: SessionRepositoryPort;
    readonly platformOperators: PlatformOperatorRepositoryPort;
    readonly customerSelection: CustomerSelectionRepositoryPort;
    readonly machinePrincipals: MachinePrincipalRepositoryPort;
    readonly machineTokenScopePolicy: MachineTokenScopePolicyRepositoryPort;
    readonly permissionCatalogs: PermissionCatalogAdministrationRepositoryPort;
    readonly roles: RoleRepositoryPort;
};

export type IamUnitOfWorkPort = UnitOfWorkPort<IamTransactionPort> & {};
