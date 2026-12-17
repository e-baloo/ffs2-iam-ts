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
import type { ClockPort } from '../ports/ClockPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type {
    RoleAuditTarget,
    RoleDenyCreationDenialReason,
    RoleDenyDeletionDenialReason,
    RoleManagementAuditEventFactoryPort,
    RolePermissionChangeDenialReason,
} from '../ports/RoleManagementAuditEventFactoryPort';
import {
    catalogNamespaceOf,
    denialContext,
    gateRoleManagementOperator,
    operatorContext,
    ownerCustomerId,
    readNowMs,
    readOperatorCommandOrigin,
    type OperatorCommandOrigin,
    readPermissionId,
    readRoleId,
    toRoleAuditTarget,
} from './RoleManagementSupport';
import type { ScopedRole } from '../../domain/authorization/ScopedRbac';

export type RolePermissionCommand = Readonly<{
    roleId: string;
    /** Exact PermissionId; no wildcard or prefix selector exists in V1. */
    permissionId: string;
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    authenticatedOperator: unknown;
    /** `http` when called by an operator route (audit origin); anything else is recorded as `internal`. */
    origin?: OperatorCommandOrigin;
}>;

type Effect = 'allow' | 'deny';
type Operation = 'add' | 'remove';
type PermissionDenialReason = RolePermissionChangeDenialReason | RoleDenyCreationDenialReason | RoleDenyDeletionDenialReason;

/**
 * Adds or removes exact allow entries and exact role-attached Deny rules on customer/tenant-owned roles for an
 * active platform operator with strictly fresh (`PT5M`) proof. A grant must be present in an imported catalog
 * and approved for the owning customer; a Deny only has to name an imported PermissionId. Removals need no
 * catalog check so that stale entries can always be cleaned up.
 */
export class ManageRolePermissionsService {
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

    addPermission(command: RolePermissionCommand) {
        return this.change(command, 'allow', 'add');
    }

    removePermission(command: RolePermissionCommand) {
        return this.change(command, 'allow', 'remove');
    }

    addDeny(command: RolePermissionCommand) {
        return this.change(command, 'deny', 'add');
    }

    removeDeny(command: RolePermissionCommand) {
        return this.change(command, 'deny', 'remove');
    }

    private change(command: RolePermissionCommand, effect: Effect, operation: Operation) {
        return executeAuditedCommand<IamTransactionPort, Readonly<{ roleId: string; permissionId: string }>>(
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
                    reasonCode: PermissionDenialReason,
                    detail: Readonly<{ role?: RoleAuditTarget; permissionId?: string }> = {}
                ): never => {
                    const input = {
                        occurredAtMs: this.readNowMs(),
                        context: denialContext(gate, origin),
                        ...detail,
                    };

                    throw new IamCommandDenied(
                        reasonCode,
                        effect === 'allow'
                            ? this.auditEvents.rolePermissionChangeDenied({
                                  ...input,
                                  reasonCode: reasonCode as RolePermissionChangeDenialReason,
                              })
                            : operation === 'add'
                              ? this.auditEvents.roleDenyCreationDenied({
                                    ...input,
                                    reasonCode: reasonCode as RoleDenyCreationDenialReason,
                                })
                              : this.auditEvents.roleDenyDeletionDenied({
                                    ...input,
                                    reasonCode: reasonCode as RoleDenyDeletionDenialReason,
                                })
                    );
                };

                if (gate.operatorUserId === undefined) {
                    return deny('actor-not-authorized');
                }

                const roleId = readRoleId(command.roleId);
                const permissionId = readPermissionId(command.permissionId);

                if (roleId === undefined || permissionId === undefined) {
                    return deny('invalid-command');
                }

                const role = transaction.roles.findRole(roleId);

                if (role === undefined) {
                    return deny('role-not-found');
                }

                const target = toRoleAuditTarget(role);
                const detail = Object.freeze({ role: target, permissionId });

                if (role.scope.kind === 'platform') {
                    return deny('invalid-command', detail);
                }

                const existing = transaction.roles.findRolePermissionEffect(roleId, permissionId);

                if (operation === 'add') {
                    if (!isPermissionAvailable(transaction, role, permissionId, effect)) {
                        return deny('permission-not-found', detail);
                    }

                    if (existing !== undefined) {
                        return deny(
                            effect === 'allow'
                                ? 'permission-already-assigned'
                                : existing === 'deny'
                                  ? 'deny-already-exists'
                                  : 'invalid-command',
                            detail
                        );
                    }

                    transaction.roles.addRolePermission({ roleId, permissionId, effect, updatedAtMs: nowMs });
                } else {
                    if (existing !== effect) {
                        return deny(effect === 'allow' ? 'permission-not-assigned' : 'deny-not-found', detail);
                    }

                    if (!transaction.roles.removeRolePermission({ roleId, permissionId, effect, updatedAtMs: nowMs })) {
                        return deny(effect === 'allow' ? 'permission-not-assigned' : 'deny-not-found', detail);
                    }
                }

                const success = {
                    role: target,
                    permissionId,
                    occurredAtMs: nowMs,
                    context: operatorContext(gate.operatorUserId, origin),
                };

                return {
                    value: Object.freeze({ roleId, permissionId }),
                    auditEvent:
                        effect === 'allow'
                            ? operation === 'add'
                                ? this.auditEvents.rolePermissionAdded(success)
                                : this.auditEvents.rolePermissionRemoved(success)
                            : operation === 'add'
                              ? this.auditEvents.roleDenyCreated(success)
                              : this.auditEvents.roleDenyDeleted(success),
                };
            }
        );
    }

    private readNowMs(): number {
        return readNowMs(this.clock.now(), 'Role permission management');
    }
}

const isPermissionAvailable = (
    transaction: IamTransactionPort,
    role: ScopedRole,
    permissionId: string,
    effect: Effect
): boolean => {
    const namespace = catalogNamespaceOf(permissionId);
    const customerId = ownerCustomerId(role.scope);

    if (namespace === undefined || customerId === undefined) {
        return false;
    }

    if (transaction.permissionCatalogs.findCatalog(namespace)?.permissionIds.includes(permissionId) !== true) {
        return false;
    }

    return (
        effect === 'deny' ||
        transaction.permissionCatalogs.findCustomerApproval(customerId, namespace)?.permissionIds.includes(permissionId) === true
    );
};
