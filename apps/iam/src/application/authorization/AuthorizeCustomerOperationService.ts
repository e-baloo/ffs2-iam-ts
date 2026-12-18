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

import { isIamAdministrativePermissionId } from '../../domain/authorization/IamAdministrativePermissions';
import { isValidPermissionId } from '../../domain/authorization/PermissionSelector';
import { RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE } from '../../domain/authorization/PermissionCatalogManifest';
import { evaluateScopedRolePermission, type ScopedRbacDenialReason } from '../../domain/authorization/ScopedRbac';
import { evaluateTenantScopedRbac } from '../../domain/authorization/TenantScopedRbac';
import { parseTenantId } from '../../domain/identifiers';
import { createCustomerLifecycle, createTenantKey, createTenantLifecycle } from '../../domain/organization';
import { isAuthenticationProofFreshAt } from '../authentication/AuthenticationProof';
import {
    resolveAuthenticatedCustomerPrincipal,
    type AuthenticatedCustomerPrincipal,
} from '../authentication/AuthenticateCustomerAccessTokenService';
import type { ClockPort } from '../ports/ClockPort';
import type { CustomerAccessTokenVerifierPort } from '../ports/CustomerAccessTokenPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { AuthorizationDecisionDenialRecorderPort } from './RecordAuthorizationDecisionDenialService';

export type CustomerOperationTarget =
    | Readonly<{ kind: 'customer' }>
    /** The tenant is always resolved inside the session customer; a request can never name another customer. */
    | Readonly<{ kind: 'tenant'; tenantId: string }>;

export type AuthorizeCustomerOperationCommand = Readonly<{
    /** Bearer token from a trusted ingress boundary; never included in the result. */
    accessToken: string;
    /** Exact catalog PermissionId; wildcards and prefixes are invalid. */
    permissionId: string;
    /** The target scope inside the token's customer. Platform scope is not decidable for a customer session. */
    target: CustomerOperationTarget;
    /** Operations classified as sensitive require phishing-resistant proof younger than five minutes. */
    requireRecentProof: boolean;
}>;

/** Stable decision reasons. Unknown future values must be treated as deny by consumers. */
export type CustomerOperationDenialReason =
    | 'invalid-request'
    | 'permission-unknown'
    | 'permission-not-approved'
    | 'membership-unavailable'
    | 'recent-proof-required'
    | ScopedRbacDenialReason;

export type AuthorizeCustomerOperationResult =
    | Readonly<{ status: 'unauthenticated' }>
    | Readonly<{ status: 'denied'; reason: CustomerOperationDenialReason }>
    | Readonly<{
          status: 'allowed';
          principal: Pick<AuthenticatedCustomerPrincipal, 'userId' | 'sessionId' | 'customerId'>;
      }>;

/**
 * Non-HTTP end-to-end decision for a customer-bound human session. In one transaction it re-derives the session,
 * User epoch and customer membership, resolves the exact target inside the session customer, requires the
 * permission to be in an imported catalog that the customer's platform-operator approval still covers, evaluates
 * current scoped roles (explicit Deny wins), optionally requires fresh strong proof, and only on allow records
 * the session activity. A denial changes nothing in the decision transaction; when a recorder is wired, a policy
 * refusal is then sampled into the audit by a separate best-effort write (ADR-095).
 *
 * Not covered here, by design: trusted resource ownership (owned by the business BC), per-permission allowed
 * scope levels (catalog manifests carry none), machine principals, the
 * decision-receipt/cache protocol and any HTTP/gRPC transport.
 */
export class AuthorizeCustomerOperationService {
    constructor(
        private readonly accessTokens: CustomerAccessTokenVerifierPort,
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        /** Maximum provider-to-IAM clock uncertainty used by the strict proof freshness predicate. */
        private readonly clockUncertaintyMs: number,
        /** Optional sampled audit of policy refusals (ADR-095); it never changes the decision. */
        private readonly denials?: AuthorizationDecisionDenialRecorderPort
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Clock uncertainty is invalid.');
        }
    }

    async execute(command: AuthorizeCustomerOperationCommand): Promise<AuthorizeCustomerOperationResult> {
        if (typeof command?.accessToken !== 'string' || command.accessToken.length === 0) {
            return UNAUTHENTICATED;
        }

        const claims = await this.accessTokens.verifyCustomerAccessToken(command.accessToken, this.readNowSeconds());

        if (claims === undefined) {
            return UNAUTHENTICATED;
        }

        const refused: { userId?: string; customerId?: AuthenticatedCustomerPrincipal['customerId'] } = {};
        const result = this.unitOfWork.runInTransaction(transaction => {
            // Sampled after BEGIN IMMEDIATE so every freshness check uses this serialized transaction's time.
            const nowSeconds = this.readNowSeconds();
            const principal = resolveAuthenticatedCustomerPrincipal(transaction, claims, nowSeconds);

            if (principal === undefined) {
                return UNAUTHENTICATED;
            }

            const denial = this.decide(transaction, principal, command, nowSeconds * 1_000);

            if (denial !== undefined) {
                refused.userId = principal.userId;
                refused.customerId = principal.customerId;

                return denial;
            }

            const activity = transaction.sessions.recordAuthorizedActivity(principal.sessionId, nowSeconds * 1_000);

            if (activity.status !== 'recorded') {
                return UNAUTHENTICATED;
            }

            return Object.freeze({
                status: 'allowed' as const,
                principal: Object.freeze({
                    userId: principal.userId,
                    sessionId: principal.sessionId,
                    customerId: principal.customerId,
                }),
            });
        });

        // Only policy refusals are audited: a malformed request or a missing fresh proof is not a policy decision.
        if (
            result.status === 'denied' &&
            result.reason !== 'invalid-request' &&
            result.reason !== 'recent-proof-required' &&
            refused.userId !== undefined &&
            refused.customerId !== undefined
        ) {
            this.denials?.record({
                principal: { kind: 'user', id: refused.userId },
                customerId: refused.customerId,
                permissionId: command.permissionId,
                reasonCode: result.reason,
            });
        }

        return result;
    }

    /** Returns a denial, or `undefined` when every check passes. */
    private decide(
        transaction: IamTransactionPort,
        principal: AuthenticatedCustomerPrincipal,
        command: AuthorizeCustomerOperationCommand,
        nowMs: number
    ): AuthorizeCustomerOperationResult | undefined {
        const permissionId = command.permissionId;

        if (!isValidPermissionId(permissionId) || typeof command.requireRecentProof !== 'boolean') {
            return deny('invalid-request');
        }

        const tenantKey = this.resolveTenantKey(principal, command.target);

        if (tenantKey === null) {
            return deny('invalid-request');
        }

        // IAM's built-in administrative permissions have no imported catalog and no per-customer approval; they are
        // decidable only at customer scope, so an administrator's reach never leaves the session customer.
        const administrative = isIamAdministrativePermissionId(permissionId);

        if (administrative && tenantKey !== undefined) {
            return deny('invalid-request');
        }

        const catalogDenial = administrative ? undefined : this.checkCatalogAndApproval(transaction, principal, permissionId);

        if (catalogDenial !== undefined) {
            return catalogDenial;
        }

        const permissions = [{ id: permissionId, allowedScopes: ALL_SCOPE_LEVELS }];
        const decision =
            tenantKey === undefined
                ? evaluateScopedRolePermission({
                      principalId: principal.userId,
                      permissionId,
                      scope: { kind: 'customer', customerId: principal.customerId },
                      permissions,
                      ...transaction.roles.loadUserRoleFacts(principal.userId, {
                          kind: 'customer',
                          customerId: principal.customerId,
                      }),
                  })
                : this.decideTenant(transaction, principal, tenantKey, permissionId, permissions);

        if (!decision.allowed) {
            return deny(decision.reason);
        }

        if (
            command.requireRecentProof &&
            !isAuthenticationProofFreshAt(principal.authenticationEvidence.proof, nowMs, {
                clockUncertaintyMs: this.clockUncertaintyMs,
                timestampPrecisionMs: principal.authenticationEvidence.timestampPrecisionMs,
            })
        ) {
            return deny('recent-proof-required');
        }

        return undefined;
    }

    /** `undefined` = customer scope, `null` = invalid target, otherwise the tenant key inside the session customer. */
    private resolveTenantKey(principal: AuthenticatedCustomerPrincipal, target: CustomerOperationTarget) {
        if (target?.kind === 'customer') {
            return undefined;
        }

        if (target?.kind !== 'tenant') {
            return null;
        }

        try {
            return createTenantKey(principal.customerId, parseTenantId(target.tenantId));
        } catch {
            return null;
        }
    }

    private checkCatalogAndApproval(
        transaction: IamTransactionPort,
        principal: AuthenticatedCustomerPrincipal,
        permissionId: string
    ): AuthorizeCustomerOperationResult | undefined {
        const namespace = permissionId.split(/[:.]/, 1)[0] ?? '';

        // Any `bc-iam` identifier that is not a built-in administrative permission is unknown and denied.
        if (namespace === RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE) {
            return deny('permission-unknown');
        }

        // Two keyed lookups, not the catalog and the approval loaded whole: a decision must not cost more as they grow.
        if (transaction.permissionCatalogs.findCatalogPermission(namespace, permissionId) === undefined) {
            return deny('permission-unknown');
        }

        return transaction.permissionCatalogs.isPermissionApprovedForCustomer(principal.customerId, namespace, permissionId)
            ? undefined
            : deny('permission-not-approved');
    }

    private decideTenant(
        transaction: IamTransactionPort,
        principal: AuthenticatedCustomerPrincipal,
        tenantKey: ReturnType<typeof createTenantKey>,
        permissionId: string,
        permissions: readonly { id: string; allowedScopes: readonly ['platform', 'customer', 'tenant'] }[]
    ) {
        const customerMembership = transaction.memberships.findCustomerMembership(principal.userId, principal.customerId);
        const customerStatus = transaction.memberships.findCustomerStatus(principal.customerId);
        const tenantMembership = transaction.memberships.findTenantMembership(principal.userId, tenantKey);
        const tenantStatus = transaction.memberships.findTenantStatus(tenantKey);

        if (
            customerMembership === undefined ||
            customerStatus === undefined ||
            tenantMembership === undefined ||
            tenantStatus === undefined
        ) {
            return Object.freeze({ allowed: false as const, reason: 'membership-unavailable' as const });
        }

        return evaluateTenantScopedRbac({
            principalId: principal.userId,
            permissionId,
            customerMembership,
            tenantMembership,
            customer: createCustomerLifecycle(principal.customerId, customerStatus),
            tenant: createTenantLifecycle(tenantKey, tenantStatus),
            permissions,
            ...transaction.roles.loadUserRoleFacts(principal.userId, { kind: 'tenant', tenantKey }),
        });
    }

    private readNowSeconds(): ReturnType<ClockPort['now']> {
        const nowSeconds = this.clock.now();

        if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
            throw new RangeError('Authorization clock value is invalid.');
        }

        return nowSeconds;
    }
}

const ALL_SCOPE_LEVELS = ['platform', 'customer', 'tenant'] as const;

const UNAUTHENTICATED: AuthorizeCustomerOperationResult = Object.freeze({ status: 'unauthenticated' });

const deny = (reason: CustomerOperationDenialReason): AuthorizeCustomerOperationResult =>
    Object.freeze({ status: 'denied', reason });
