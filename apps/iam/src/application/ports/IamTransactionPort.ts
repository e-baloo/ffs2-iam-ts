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
import type { OperatorSessionRepositoryPort } from './OperatorSessionRepositoryPort';
import type { SessionRepositoryPort } from './SessionRepositoryPort';
import type { PlatformOperatorRepositoryPort } from './PlatformOperatorRepositoryPort';
import type { CustomerSelectionRepositoryPort } from './CustomerSelectionRepositoryPort';
import type { AuthenticationConfigurationRepositoryPort } from './AuthenticationConfigurationRepositoryPort';
import type { MachinePrincipalRepositoryPort } from './MachinePrincipalRepositoryPort';
import type { MachineTokenScopePolicyRepositoryPort } from './MachineTokenScopePolicyRepositoryPort';
import type { OrganizationProjectionRepositoryPort } from './OrganizationProjectionRepositoryPort';
import type { OrganizationSyncRepositoryPort } from './OrganizationSyncRepositoryPort';
import type { PermissionCatalogAdministrationRepositoryPort } from './PermissionCatalogAdministrationRepositoryPort';
import type { RoleRepositoryPort } from './RoleRepositoryPort';

/** A membership as administrators see it: the internal User id, never an external identity. */
export type MembershipListItem = Readonly<{
    userId: string;
    /** Customer memberships carry a status; tenant memberships have none. */
    status?: 'active' | 'suspended';
    /** The customer's own display label for this member; absent when none was set. */
    label?: string;
    createdAtMs: number;
}>;

export type MembershipListResult = Readonly<{ items: readonly MembershipListItem[]; totalItems: number }>;

/** Minimal write/read repository available only inside a local IAM transaction. */
export type MembershipRepositoryPort = {
    /**
     * Memberships of exactly this customer, ordered by User id; offset/limit are already validated. `search` is a
     * folded term (`parseMembershipSearchQuery`) matched as a literal substring of the folded display label, before
     * the total and the page; members without a label never match.
     */
    listCustomerMemberships(
        query: Readonly<{ customerId: CustomerId; search?: string; offset: number; limit: number }>
    ): MembershipListResult;
    /** Memberships of exactly this tenant, ordered by User id; the caller checks that the tenant exists. */
    listTenantMemberships(
        query: Readonly<{ tenantKey: TenantKey; search?: string; offset: number; limit: number }>
    ): MembershipListResult;
    findCustomerStatus(customerId: CustomerId): OrganizationStatus | undefined;
    findTenantStatus(key: TenantKey): OrganizationStatus | undefined;
    findCustomerMembership(
        userId: string,
        customerId: CustomerId
    ): CustomerMembership<string> | undefined;
    /**
     * Sets or clears (`undefined`) the customer's display label of a member. `unchanged` writes nothing; `missing`
     * means this customer has no such membership. `displayLabel` must already be a parsed label.
     */
    setCustomerMembershipDisplayLabel(
        query: Readonly<{ userId: string; customerId: CustomerId; displayLabel: string | undefined; updatedAtMs: number }>
    ): 'changed' | 'unchanged' | 'missing';
    /**
     * Sets the status of an existing customer membership. `unchanged` writes nothing; `missing` means this
     * customer has no such membership. It never touches sessions or roles: the caller does, in its transaction.
     */
    setCustomerMembershipStatus(
        query: Readonly<{ userId: string; customerId: CustomerId; status: 'active' | 'suspended'; updatedAtMs: number }>
    ): 'changed' | 'unchanged' | 'missing';
    findTenantMembership(userId: string, key: TenantKey): TenantMembership<string> | undefined;
    /** `displayLabel` must already be a parsed membership display label. */
    createCustomerMembership(membership: CustomerMembership<string>, createdAtMs: number, displayLabel?: string): void;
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
export type ActiveExternalIdentity = Readonly<{
    userId: string;
    subject: string;
    securityEpoch: UserSecurityEpoch;
}>;

export type UserIdentityRepositoryPort = {
    findUserStatus(userId: string): UserStatus | undefined;
    findUserSecurityEpoch(userId: string): UserSecurityEpoch | undefined;
    /** Compare-and-increment the current active User epoch; returns the new epoch on success. */
    advanceUserSecurityEpoch(
        userId: string,
        expectedEpoch: UserSecurityEpoch,
        updatedAtMs: number
    ): UserSecurityEpoch | undefined;
    /**
     * Compare-and-set of a User's status between `active` and `suspended` only (a `deleted` User never changes
     * here). Returns whether the row changed. Epoch and sessions are the caller's business, in its transaction.
     */
    changeUserStatus(
        query: Readonly<{ userId: string; from: 'active' | 'suspended'; to: 'active' | 'suspended'; updatedAtMs: number }>
    ): boolean;
    findUserIdByExternalIdentity(issuer: string, subject: string): string | undefined;
    /**
     * Pages the identities of one issuer bound to an `active` User, ordered by `userId` (keyset pagination), with
     * the epoch each was read at so a later write can fence against a concurrent change.
     */
    listActiveExternalIdentities(
        query: Readonly<{ issuer: string; afterUserId?: string; limit: number }>
    ): readonly ActiveExternalIdentity[];
    createUser(userId: string, status: UserStatus, createdAtMs: number): void;
    bindExternalIdentity(identity: ExternalIdentityReference, createdAtMs: number): void;
};

/** Transaction-scoped application services available to write use cases. */
export type IamTransactionPort = {
    readonly auditOutbox: AuditOutboxPort;
    readonly identities: UserIdentityRepositoryPort;
    readonly memberships: MembershipRepositoryPort;
    readonly sessions: SessionRepositoryPort;
    readonly operatorSessions: OperatorSessionRepositoryPort;
    readonly platformOperators: PlatformOperatorRepositoryPort;
    readonly customerSelection: CustomerSelectionRepositoryPort;
    readonly machinePrincipals: MachinePrincipalRepositoryPort;
    readonly authenticationConfiguration: AuthenticationConfigurationRepositoryPort;
    readonly machineTokenScopePolicy: MachineTokenScopePolicyRepositoryPort;
    readonly permissionCatalogs: PermissionCatalogAdministrationRepositoryPort;
    readonly roles: RoleRepositoryPort;
    readonly organizationProjection: OrganizationProjectionRepositoryPort;
    readonly organizationSync: OrganizationSyncRepositoryPort;
};

export type IamUnitOfWorkPort = UnitOfWorkPort<IamTransactionPort> & {};
