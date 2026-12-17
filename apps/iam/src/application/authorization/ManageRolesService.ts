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

import { CUSTOMER_IAM_ADMIN_ROLE_NAME } from '../../domain/authorization/IamAdministrativePermissions';
import { executeAuditedCommand, IamCommandDenied } from '../commands/executeAuditedCommand';
import type { ClockPort } from '../ports/ClockPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type {
    RoleCreationDenialReason,
    RoleDeletionDenialReason,
    RoleManagementAuditEventFactoryPort,
} from '../ports/RoleManagementAuditEventFactoryPort';
import type { UuidV7Port } from '../ports/UuidV7Port';
import {
    denialContext,
    gateRoleManagementOperator,
    isOwnerScopeActive,
    operatorContext,
    readNowMs,
    readOperatorCommandOrigin,
    type OperatorCommandOrigin,
    readOwnerScope,
    readRoleId,
    toAuditScope,
    toRoleAuditTarget,
    type RoleOwnerScopeCommand,
} from './RoleManagementSupport';

export type CreateRoleCommand = Readonly<{
    /** Display label only; unique per owner scope and never recorded in audit events. */
    name: string;
    ownerScope: RoleOwnerScopeCommand;
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    authenticatedOperator: unknown;
    /** `http` when called by an operator route (audit origin); anything else is recorded as `internal`. */
    origin?: OperatorCommandOrigin;
}>;

export type DeleteRoleCommand = Readonly<{
    roleId: string;
    authenticatedOperator: unknown;
    /** `http` when called by an operator route (audit origin); anything else is recorded as `internal`. */
    origin?: OperatorCommandOrigin;
}>;

/**
 * Creates or deletes customer- and tenant-owned roles for an active platform operator with strictly fresh
 * (`PT5M`) proof. A new role is empty; permissions and assignments are separate audited changes, and only an
 * empty role can be deleted so that no grant or assignment disappears without its own audit event.
 */
export class ManageRolesService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly uuidV7: UuidV7Port,
        private readonly auditEvents: RoleManagementAuditEventFactoryPort,
        private readonly clockUncertaintyMs: number
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Provider clock uncertainty must be a non-negative safe integer.');
        }
    }

    createRole(command: CreateRoleCommand) {
        return executeAuditedCommand<IamTransactionPort, Readonly<{ roleId: string }>>(this.unitOfWork, transaction => {
            const nowMs = this.readNowMs();
            const origin = readOperatorCommandOrigin(command?.origin);
            const gate = gateRoleManagementOperator(transaction, command?.authenticatedOperator, nowMs, this.clockUncertaintyMs);
            const deny = (reasonCode: RoleCreationDenialReason): never => {
                throw new IamCommandDenied(
                    reasonCode,
                    this.auditEvents.roleCreationDenied({
                        occurredAtMs: this.readNowMs(),
                        context: denialContext(gate, origin),
                        reasonCode,
                    })
                );
            };

            if (gate.operatorUserId === undefined) {
                return deny('actor-not-authorized');
            }

            const name = command.name;
            const ownerScope = readOwnerScope(command.ownerScope);

            // The administrator role's name is reserved: only the provisioning use case may create it.
            if (!isValidRoleName(name) || name === CUSTOMER_IAM_ADMIN_ROLE_NAME || ownerScope === undefined) {
                return deny('invalid-command');
            }

            if (!isOwnerScopeActive(transaction, ownerScope)) {
                return deny('owner-scope-unavailable');
            }

            if (transaction.roles.findRoleIdByScopeAndName(ownerScope, name) !== undefined) {
                return deny('role-already-exists');
            }

            const roleId = this.uuidV7.generate();

            transaction.roles.createRole({
                roleId,
                name,
                scope: ownerScope,
                permissionIds: [],
                deniedPermissionIds: [],
                createdAtMs: nowMs,
            });

            return {
                value: Object.freeze({ roleId }),
                auditEvent: this.auditEvents.roleCreated({
                    role: Object.freeze({ roleId, scope: toAuditScope(ownerScope) }),
                    occurredAtMs: nowMs,
                    context: operatorContext(gate.operatorUserId, origin),
                }),
            };
        });
    }

    deleteRole(command: DeleteRoleCommand) {
        return executeAuditedCommand<IamTransactionPort, Readonly<{ roleId: string }>>(this.unitOfWork, transaction => {
            const nowMs = this.readNowMs();
            const origin = readOperatorCommandOrigin(command?.origin);
            const gate = gateRoleManagementOperator(transaction, command?.authenticatedOperator, nowMs, this.clockUncertaintyMs);
            const deny = (
                reasonCode: RoleDeletionDenialReason,
                role?: ReturnType<typeof toRoleAuditTarget>
            ): never => {
                throw new IamCommandDenied(
                    reasonCode,
                    this.auditEvents.roleDeletionDenied({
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

            if (roleId === undefined) {
                return deny('invalid-command');
            }

            const role = transaction.roles.findRole(roleId);

            if (role === undefined) {
                return deny('role-not-found');
            }

            const target = toRoleAuditTarget(role);

            if (role.scope.kind === 'platform' || !transaction.roles.isRoleEmpty(roleId)) {
                return deny('invalid-command', target);
            }

            if (!transaction.roles.deleteRole({ roleId })) {
                return deny('role-not-found');
            }

            return {
                value: Object.freeze({ roleId }),
                auditEvent: this.auditEvents.roleDeleted({
                    role: target,
                    occurredAtMs: nowMs,
                    context: operatorContext(gate.operatorUserId, origin),
                }),
            };
        });
    }

    private readNowMs(): number {
        return readNowMs(this.clock.now(), 'Role management');
    }
}

const isValidRoleName = (value: unknown): value is string =>
    typeof value === 'string' && value.length >= 1 && value.length <= 100 && value.trim() === value && !/\p{Cc}/u.test(value);
