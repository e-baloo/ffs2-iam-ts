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

import { executeAuditedCommand, IamCommandDenied } from '../commands/executeAuditedCommand';
import type { AuditRolePrincipalKind } from '../ports/AuditOutboxPort';
import type { ClockPort } from '../ports/ClockPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type {
    RoleAssignmentCreationDenialReason,
    RoleAssignmentDeletionDenialReason,
    RoleAuditTarget,
    RoleManagementAuditEventFactoryPort,
} from '../ports/RoleManagementAuditEventFactoryPort';
import type { AuthorizationScope } from '../../domain/authorization/AuthorizationScope';
import { ServicePrincipalIdSchema } from '../../domain/identifiers';
import {
    denialContext,
    gateRoleManagementOperator,
    operatorContext,
    ownerCustomerId,
    readNowMs,
    readOperatorCommandOrigin,
    type OperatorCommandOrigin,
    readRoleId,
    toRoleAuditTarget,
} from './RoleManagementSupport';

export type RoleAssignmentPrincipalCommand =
    | Readonly<{ kind: 'user'; userId: string }>
    | Readonly<{ kind: 'machine-principal'; servicePrincipalId: string }>;

export type RoleAssignmentCommand = Readonly<{
    roleId: string;
    principal: RoleAssignmentPrincipalCommand;
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    authenticatedOperator: unknown;
    /** `http` when called by an operator route (audit origin); anything else is recorded as `internal`. */
    origin?: OperatorCommandOrigin;
}>;

type ResolvedPrincipal = Readonly<{ principalKind: AuditRolePrincipalKind; principalId: string }>;

/**
 * Assigns or removes a customer/tenant-owned role for one User or customer-bound machine principal, for an
 * active platform operator with strictly fresh (`PT5M`) proof. The assignment scope always equals the role's
 * owner scope. Creation needs an active principal inside that scope; removal only needs the assignment, so
 * access can always be withdrawn from a suspended principal.
 */
export class ManageRoleAssignmentsService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: RoleManagementAuditEventFactoryPort,
        private readonly clockUncertaintyMs: number
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Provider clock uncertainty must be a non-negative safe integer.');
        }
    }

    assignRole(command: RoleAssignmentCommand) {
        return executeAuditedCommand<IamTransactionPort, ResolvedPrincipal & Readonly<{ roleId: string }>>(
            this.unitOfWork,
            transaction => {
                const nowMs = this.readNowMs();
                const origin = readOperatorCommandOrigin(command?.origin);
                const gate = gateRoleManagementOperator(
                    transaction,
                    command?.authenticatedOperator,
                    nowMs,
                    this.clockUncertaintyMs
                );
                const deny = (
                    reasonCode: RoleAssignmentCreationDenialReason,
                    detail: Readonly<{ role?: RoleAuditTarget; principal?: ResolvedPrincipal }> = {}
                ): never => {
                    throw new IamCommandDenied(
                        reasonCode,
                        this.auditEvents.roleAssignmentCreationDenied({
                            occurredAtMs: this.readNowMs(),
                            context: denialContext(gate, origin),
                            reasonCode,
                            ...detail,
                        })
                    );
                };

                if (gate.operatorUserId === undefined) {
                    return deny('actor-not-authorized');
                }

                const roleId = readRoleId(command.roleId);
                const principal = readPrincipal(command.principal);

                if (roleId === undefined || principal === undefined) {
                    return deny('invalid-command');
                }

                const role = transaction.roles.findRole(roleId);

                if (role === undefined) {
                    return deny('role-not-found');
                }

                const target = toRoleAuditTarget(role);

                if (role.scope.kind === 'platform') {
                    return deny('invalid-command', { role: target });
                }

                const availability = resolveAssignmentAvailability(transaction, role.scope, principal);

                if (availability !== 'available') {
                    return deny(availability, {
                        role: target,
                        ...(availability === 'principal-unavailable' ? {} : { principal: principalReference(principal) }),
                    });
                }

                const reference = principalReference(principal);
                const exists =
                    principal.kind === 'user'
                        ? transaction.roles.hasUserRoleAssignment(principal.userId, roleId)
                        : transaction.roles.hasServicePrincipalRoleAssignment(principal.servicePrincipalId, roleId);

                if (exists) {
                    return deny('assignment-already-exists', { role: target, principal: reference });
                }

                if (principal.kind === 'user') {
                    transaction.roles.assignRoleToUser({
                        userId: principal.userId,
                        roleId,
                        scope: role.scope,
                        createdAtMs: nowMs,
                    });
                } else {
                    transaction.roles.assignRoleToServicePrincipal({
                        servicePrincipalId: principal.servicePrincipalId,
                        customerId: ownerCustomerId(role.scope)!,
                        roleId,
                        scope: role.scope,
                        createdAtMs: nowMs,
                    });
                }

                return {
                    value: Object.freeze({ roleId, ...reference }),
                    auditEvent: this.auditEvents.roleAssignmentCreated({
                        role: target,
                        ...reference,
                        occurredAtMs: nowMs,
                        context: operatorContext(gate.operatorUserId, origin),
                    }),
                };
            }
        );
    }

    unassignRole(command: RoleAssignmentCommand) {
        return executeAuditedCommand<IamTransactionPort, ResolvedPrincipal & Readonly<{ roleId: string }>>(
            this.unitOfWork,
            transaction => {
                const nowMs = this.readNowMs();
                const origin = readOperatorCommandOrigin(command?.origin);
                const gate = gateRoleManagementOperator(
                    transaction,
                    command?.authenticatedOperator,
                    nowMs,
                    this.clockUncertaintyMs
                );
                const deny = (
                    reasonCode: RoleAssignmentDeletionDenialReason,
                    role?: RoleAuditTarget
                ): never => {
                    throw new IamCommandDenied(
                        reasonCode,
                        this.auditEvents.roleAssignmentDeletionDenied({
                            occurredAtMs: this.readNowMs(),
                            context: denialContext(gate, origin),
                            reasonCode,
                            ...(role === undefined ? {} : { role }),
                        })
                    );
                };

                if (gate.operatorUserId === undefined) {
                    return deny('actor-not-authorized');
                }

                const roleId = readRoleId(command.roleId);
                const principal = readPrincipal(command.principal);

                if (roleId === undefined || principal === undefined) {
                    return deny('invalid-command');
                }

                const role = transaction.roles.findRole(roleId);

                if (role === undefined) {
                    return deny('role-not-found');
                }

                const target = toRoleAuditTarget(role);

                if (role.scope.kind === 'platform') {
                    return deny('invalid-command', target);
                }

                const removed =
                    principal.kind === 'user'
                        ? transaction.roles.removeUserRoleAssignment(principal.userId, roleId)
                        : transaction.roles.removeServicePrincipalRoleAssignment(principal.servicePrincipalId, roleId);

                if (!removed) {
                    return deny('assignment-not-found', target);
                }

                const reference = principalReference(principal);

                return {
                    value: Object.freeze({ roleId, ...reference }),
                    auditEvent: this.auditEvents.roleAssignmentDeleted({
                        role: target,
                        ...reference,
                        occurredAtMs: nowMs,
                        context: operatorContext(gate.operatorUserId, origin),
                    }),
                };
            }
        );
    }

    private readNowMs(): number {
        return readNowMs(this.clock.now(), 'Role assignment management');
    }
}

const readPrincipal = (value: unknown): RoleAssignmentPrincipalCommand | undefined => {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
        return undefined;
    }

    const principal = value as Record<string, unknown>;

    if (principal.kind === 'user' && Object.keys(principal).length === 2) {
        const userId = principal.userId;

        return typeof userId === 'string' && userId.length > 0 && userId.length <= 128
            ? Object.freeze({ kind: 'user' as const, userId })
            : undefined;
    }

    if (principal.kind === 'machine-principal' && Object.keys(principal).length === 2) {
        const servicePrincipalId = ServicePrincipalIdSchema.safeParse(principal.servicePrincipalId);

        return servicePrincipalId.success
            ? Object.freeze({ kind: 'machine-principal' as const, servicePrincipalId: servicePrincipalId.data })
            : undefined;
    }

    return undefined;
};

const principalReference = (principal: RoleAssignmentPrincipalCommand): ResolvedPrincipal =>
    Object.freeze({
        principalKind: principal.kind,
        principalId: principal.kind === 'user' ? principal.userId : principal.servicePrincipalId,
    });

/** Whether a principal may receive a role owned by `scope`: active principal, active scope, own-customer membership. */
export const resolveAssignmentAvailability = (
    transaction: IamTransactionPort,
    scope: AuthorizationScope,
    principal: RoleAssignmentPrincipalCommand
): 'available' | 'principal-unavailable' | 'scope-unavailable' => {
    if (scope.kind === 'platform') {
        return 'scope-unavailable';
    }

    const customerId = ownerCustomerId(scope)!;
    const scopeIsActive =
        transaction.memberships.findCustomerStatus(customerId) === 'active' &&
        (scope.kind !== 'tenant' || transaction.memberships.findTenantStatus(scope.tenantKey) === 'active');

    if (principal.kind === 'user') {
        if (transaction.identities.findUserStatus(principal.userId) !== 'active') {
            return 'principal-unavailable';
        }

        const hasMembership =
            transaction.memberships.findCustomerMembership(principal.userId, customerId)?.status === 'active' &&
            (scope.kind !== 'tenant' ||
                transaction.memberships.findTenantMembership(principal.userId, scope.tenantKey) !== undefined);

        return scopeIsActive && hasMembership ? 'available' : 'scope-unavailable';
    }

    const record = transaction.machinePrincipals.findPrincipal(
        ServicePrincipalIdSchema.parse(principal.servicePrincipalId)
    );

    if (record === undefined || !record.isActive) {
        return 'principal-unavailable';
    }

    return scopeIsActive && record.customerId === customerId && record.customerStatus === 'active'
        ? 'available'
        : 'scope-unavailable';
};
