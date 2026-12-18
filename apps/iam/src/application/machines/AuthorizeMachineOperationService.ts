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

import { isValidMachineResourceIdentifier } from '../../domain/authorization/MachineTokenAudience';
import { evaluateMachineScopedPermission, type MachineScopedRbacDecision } from '../../domain/authorization/MachineScopedRbac';
import { RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE } from '../../domain/authorization/PermissionCatalogManifest';
import { isValidPermissionId } from '../../domain/authorization/PermissionSelector';
import { parseTenantId } from '../../domain/identifiers';
import {
    createCustomerLifecycle,
    createTenantKey,
    createTenantLifecycle,
    isTenantLifecycleAvailable,
} from '../../domain/organization';
import type { ClockPort } from '../ports/ClockPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { AuthorizationDecisionDenialRecorderPort } from '../authorization/RecordAuthorizationDecisionDenialService';
import type { MachineAccessTokenClaims, MachineAccessTokenVerifierPort } from '../ports/MachineAccessTokenPort';
import {
    resolveAuthenticatedMachinePrincipal,
    type AuthenticatedMachinePrincipal,
} from './AuthenticateMachineAccessTokenService';

export type MachineOperationTarget =
    | Readonly<{ kind: 'customer' }>
    /** The tenant is always resolved inside the principal's own customer; a request can never name another one. */
    | Readonly<{ kind: 'tenant'; tenantId: string }>;

export type AuthorizeMachineOperationCommand = Readonly<{
    /** Bearer IAM machine token from a trusted ingress boundary; never included in the result. */
    accessToken: string;
    /** Derived from the calling BC's authenticated mTLS identity, never from request data. */
    expectedResource: string;
    /** Exact catalog PermissionId; wildcards and prefixes are invalid. */
    permissionId: string;
    /** The target scope inside the principal's customer. Platform scope is not decidable for a machine. */
    target: MachineOperationTarget;
}>;

/** Stable decision reasons. Unknown future values must be treated as deny by consumers. */
export type MachineOperationDenialReason =
    | 'invalid-request'
    | 'permission-unknown'
    | 'permission-not-for-audience'
    | 'permission-not-approved'
    | 'tenant-unavailable'
    | Extract<MachineScopedRbacDecision, { allowed: false }>['reason'];

export type AuthorizeMachineOperationResult =
    | Readonly<{ status: 'unauthenticated' }>
    | Readonly<{ status: 'temporarily-unavailable' }>
    | Readonly<{ status: 'denied'; reason: MachineOperationDenialReason }>
    | Readonly<{
          status: 'allowed';
          principal: Pick<AuthenticatedMachinePrincipal, 'servicePrincipalId' | 'bindingId' | 'customerId' | 'tokenId'>;
      }>;

/**
 * Non-HTTP end-to-end decision for a machine principal. In one transaction it verifies the IAM machine token
 * for the caller's exact resource audience, re-derives the current binding/principal/customer state, requires
 * the PermissionId to belong to the catalog that owns that audience, to be imported and still approved for the
 * principal's customer, applies the token's scope ceiling, and then evaluates the principal's current scoped
 * roles (explicit Deny wins). The token only narrows: current IAM RBAC is the final decision. The decision
 * transaction writes nothing, for allow or deny; when a recorder is wired, a policy refusal is then sampled into the
 * audit by a separate best-effort write (ADR-095).
 *
 * Not covered here, by design: trusted resource ownership (owned by the business BC), per-permission scope levels
 * (catalog manifests carry none), IAM administrative permissions (never machine-grantable; reserved namespace denied), mTLS/BC identity mapping, the decision-receipt/cache protocol and any transport.
 */
export class AuthorizeMachineOperationService {
    constructor(
        private readonly accessTokens: MachineAccessTokenVerifierPort,
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        /** Optional sampled audit of policy refusals (ADR-095); it never changes the decision. */
        private readonly denials?: AuthorizationDecisionDenialRecorderPort
    ) {}

    async execute(command: AuthorizeMachineOperationCommand): Promise<AuthorizeMachineOperationResult> {
        if (
            typeof command?.accessToken !== 'string' ||
            command.accessToken.length === 0 ||
            !isValidMachineResourceIdentifier(command.expectedResource)
        ) {
            return UNAUTHENTICATED;
        }

        let claims: MachineAccessTokenClaims | undefined;

        try {
            claims = await this.accessTokens.verifyMachineAccessToken(
                command.accessToken,
                command.expectedResource,
                this.clock.now()
            );
        } catch {
            return TEMPORARILY_UNAVAILABLE;
        }

        if (claims === undefined) {
            return UNAUTHENTICATED;
        }

        const refused: { servicePrincipalId?: string; customerId?: AuthenticatedMachinePrincipal['customerId'] } = {};
        let result: AuthorizeMachineOperationResult;

        try {
            result = this.unitOfWork.runInTransaction(transaction => {
                const principal = resolveAuthenticatedMachinePrincipal(transaction, claims);

                if (principal === undefined) {
                    return UNAUTHENTICATED;
                }

                const denial = this.decide(transaction, principal, command);

                if (denial !== undefined) {
                    refused.servicePrincipalId = principal.servicePrincipalId;
                    refused.customerId = principal.customerId;

                    return denial;
                }

                return Object.freeze({
                    status: 'allowed' as const,
                    principal: Object.freeze({
                        servicePrincipalId: principal.servicePrincipalId,
                        bindingId: principal.bindingId,
                        customerId: principal.customerId,
                        tokenId: principal.tokenId,
                    }),
                });
            });
        } catch {
            return TEMPORARILY_UNAVAILABLE;
        }

        // Only policy refusals are audited: a malformed request is not a policy decision.
        if (
            result.status === 'denied' &&
            result.reason !== 'invalid-request' &&
            refused.servicePrincipalId !== undefined &&
            refused.customerId !== undefined
        ) {
            this.denials?.record({
                principal: { kind: 'machine-principal', id: refused.servicePrincipalId },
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
        principal: AuthenticatedMachinePrincipal,
        command: AuthorizeMachineOperationCommand
    ): AuthorizeMachineOperationResult | undefined {
        const permissionId = command.permissionId;

        if (!isValidPermissionId(permissionId)) {
            return deny('invalid-request');
        }

        const tenantKey = this.resolveTenantKey(principal, command.target);

        if (tenantKey === null) {
            return deny('invalid-request');
        }

        const catalogDenial = this.checkCatalogAndApproval(transaction, principal, permissionId);

        if (catalogDenial !== undefined) {
            return catalogDenial;
        }

        if (tenantKey !== undefined) {
            const customerStatus = transaction.memberships.findCustomerStatus(principal.customerId);
            const tenantStatus = transaction.memberships.findTenantStatus(tenantKey);

            if (
                customerStatus === undefined ||
                tenantStatus === undefined ||
                !isTenantLifecycleAvailable(
                    createCustomerLifecycle(principal.customerId, customerStatus),
                    createTenantLifecycle(tenantKey, tenantStatus)
                )
            ) {
                return deny('tenant-unavailable');
            }
        }

        const scope =
            tenantKey === undefined
                ? ({ kind: 'customer', customerId: principal.customerId } as const)
                : ({ kind: 'tenant', tenantKey } as const);
        const decision = evaluateMachineScopedPermission({
            principalId: principal.servicePrincipalId,
            permissionId,
            scope,
            permissions: [{ id: permissionId, allowedScopes: ALL_SCOPE_LEVELS }],
            tokenPermissionIds: principal.permissionIds,
            ...transaction.roles.loadServicePrincipalRoleFacts(principal.servicePrincipalId, scope),
        });

        return decision.allowed ? undefined : deny(decision.reason);
    }

    /** `undefined` = customer scope, `null` = invalid target, otherwise the tenant key inside the principal's customer. */
    private resolveTenantKey(principal: AuthenticatedMachinePrincipal, target: MachineOperationTarget) {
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
        principal: AuthenticatedMachinePrincipal,
        permissionId: string
    ): AuthorizeMachineOperationResult | undefined {
        const namespace = permissionId.split(/[:.]/, 1)[0] ?? '';

        // IAM administrative permissions are never machine-grantable (built-in ones included): default deny.
        if (namespace === RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE) {
            return deny('permission-unknown');
        }

        const catalog = transaction.permissionCatalogs.findCatalogPermission(namespace, permissionId);

        if (catalog === undefined) {
            return deny('permission-unknown');
        }

        // The token is bound to one resource audience; its BC may only ask about the catalog that owns that resource.
        if (catalog.resourceIdentifier !== principal.resource) {
            return deny('permission-not-for-audience');
        }

        return transaction.permissionCatalogs.isPermissionApprovedForCustomer(principal.customerId, namespace, permissionId)
            ? undefined
            : deny('permission-not-approved');
    }
}

const ALL_SCOPE_LEVELS = Object.freeze(['platform', 'customer', 'tenant'] as const);
const UNAUTHENTICATED: AuthorizeMachineOperationResult = Object.freeze({ status: 'unauthenticated' });
const TEMPORARILY_UNAVAILABLE: AuthorizeMachineOperationResult = Object.freeze({ status: 'temporarily-unavailable' });

const deny = (reason: MachineOperationDenialReason): AuthorizeMachineOperationResult =>
    Object.freeze({ status: 'denied', reason });
