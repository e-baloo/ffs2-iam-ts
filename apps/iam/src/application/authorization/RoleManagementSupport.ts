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

import type { AuthenticatedCustomerPrincipal } from '../authentication/AuthenticateCustomerAccessTokenService';
import type { AuditScope } from '../ports/AuditOutboxPort';
import type { IamTransactionPort } from '../ports/IamTransactionPort';
import type { RoleAuditContext, RoleAuditTarget } from '../ports/RoleManagementAuditEventFactoryPort';
import type { AuthorizationScope } from '../../domain/authorization/AuthorizationScope';
import { RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE } from '../../domain/authorization/PermissionCatalogManifest';
import { isValidPermissionId } from '../../domain/authorization/PermissionSelector';
import type { ScopedRole } from '../../domain/authorization/ScopedRbac';
import { CustomerIdSchema, TenantIdSchema } from '../../domain/identifiers';
import { createTenantKey } from '../../domain/organization';
import { hasActiveOperatorWithFreshProof, readAuthenticatedPrincipal } from './PlatformOperatorRecentProof';

/** Owner scope a role-management command may name. Platform-owned roles are out of scope until IAM admin permissions exist. */
export type RoleOwnerScopeCommand =
    | Readonly<{ kind: 'customer'; customerId: string }>
    | Readonly<{ kind: 'tenant'; customerId: string; tenantId: string }>;

export type RoleManagementOperatorGate = Readonly<{
    /** Present once the caller's User could be resolved; `platform-operator` only for an existing operator binding. */
    actor?: NonNullable<RoleAuditContext['actor']>;
    /** Defined only when the caller is an active operator whose session proof is strictly fresh (`PT5M`). */
    operatorUserId?: string;
}>;

/**
 * Re-derives operator authority from current transaction state: shaped IAM-authenticated principal, active
 * platform-operator binding and strictly fresh verified phishing-resistant proof. Never trusts request fields.
 */
export const gateRoleManagementOperator = (
    transaction: IamTransactionPort,
    authenticatedOperator: unknown,
    nowMs: number,
    clockUncertaintyMs: number
): RoleManagementOperatorGate => {
    const principal: AuthenticatedCustomerPrincipal | undefined = readAuthenticatedPrincipal(authenticatedOperator);

    if (principal === undefined) {
        return Object.freeze({});
    }

    const status = transaction.platformOperators.findPlatformOperatorStatus(principal.userId);
    const actor = Object.freeze({
        kind: status === undefined ? ('user' as const) : ('platform-operator' as const),
        id: principal.userId,
    });

    return hasActiveOperatorWithFreshProof(transaction, principal, nowMs, clockUncertaintyMs)
        ? Object.freeze({ actor, operatorUserId: principal.userId })
        : Object.freeze({ actor });
};

/** Where an operator command came from: only the HTTP adapter says `http`; anything else is an internal call. */
export type OperatorCommandOrigin = 'http' | 'internal';

export const readOperatorCommandOrigin = (value: unknown): OperatorCommandOrigin => (value === 'http' ? 'http' : 'internal');

export const denialContext = (gate: RoleManagementOperatorGate, origin: OperatorCommandOrigin = 'internal'): RoleAuditContext =>
    Object.freeze({ origin, ...(gate.actor === undefined ? {} : { actor: gate.actor }) });

export const operatorContext = (operatorUserId: string, origin: OperatorCommandOrigin = 'internal') =>
    Object.freeze({
        origin,
        actor: Object.freeze({ kind: 'platform-operator' as const, id: operatorUserId }),
    });

export const readRoleId = (value: unknown): string | undefined =>
    typeof value === 'string' && value.length > 0 && value.length <= 128 ? value : undefined;

export const readPermissionId = (value: unknown): string | undefined => (isValidPermissionId(value) ? value : undefined);

export const readOwnerScope = (value: unknown): AuthorizationScope | undefined => {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
        return undefined;
    }

    const scope = value as Record<string, unknown>;
    const customerId = CustomerIdSchema.safeParse(scope.customerId);

    if (!customerId.success) {
        return undefined;
    }

    if (scope.kind === 'customer' && Object.keys(scope).length === 2) {
        return Object.freeze({ kind: 'customer' as const, customerId: customerId.data });
    }

    const tenantId = TenantIdSchema.safeParse(scope.tenantId);

    return scope.kind === 'tenant' && Object.keys(scope).length === 3 && tenantId.success
        ? Object.freeze({
              kind: 'tenant' as const,
              tenantKey: createTenantKey(customerId.data, tenantId.data),
          })
        : undefined;
};

export const toAuditScope = (scope: AuthorizationScope): AuditScope => {
    switch (scope.kind) {
        case 'platform':
            return Object.freeze({ kind: 'platform' as const });
        case 'customer':
            return Object.freeze({ customerId: scope.customerId });
        case 'tenant':
            return Object.freeze({ customerId: scope.tenantKey.customerId, tenantId: scope.tenantKey.tenantId });
    }
};

export const toRoleAuditTarget = (role: ScopedRole): RoleAuditTarget =>
    Object.freeze({ roleId: role.id, scope: toAuditScope(role.scope) });

/** Customer that owns a customer/tenant role scope; undefined for the platform scope. */
export const ownerCustomerId = (scope: AuthorizationScope) =>
    scope.kind === 'platform' ? undefined : scope.kind === 'customer' ? scope.customerId : scope.tenantKey.customerId;

/** True while the role's owning customer (and tenant, when tenant-owned) exists and is active. */
export const isOwnerScopeActive = (transaction: IamTransactionPort, scope: AuthorizationScope): boolean => {
    switch (scope.kind) {
        case 'platform':
            return false;
        case 'customer':
            return transaction.memberships.findCustomerStatus(scope.customerId) === 'active';
        case 'tenant':
            return (
                transaction.memberships.findCustomerStatus(scope.tenantKey.customerId) === 'active' &&
                transaction.memberships.findTenantStatus(scope.tenantKey) === 'active'
            );
    }
};

/** Catalog namespace is the PermissionId up to its first `:` or `.`; the IAM namespace is never a catalog. */
export const catalogNamespaceOf = (permissionId: string): string | undefined => {
    const namespace = permissionId.split(/[:.]/, 1)[0] ?? '';

    return namespace.length === 0 || namespace === RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE ? undefined : namespace;
};

export const readNowMs = (nowSeconds: number, label: string): number => {
    const nowMs = nowSeconds * 1_000;

    if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
        throw new RangeError(`${label} clock value is invalid.`);
    }

    return nowMs;
};
