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
    RoleAssignmentDeletionDenialReason,
    RoleAssignmentRemovalAuditContext,
    RoleAuditContext,
    RoleAuditTarget,
    RoleManagementAuditEventFactoryPort,
} from '../ports/RoleManagementAuditEventFactoryPort';
import {
    CUSTOMER_IAM_ADMIN_ROLE_NAME,
} from '../../domain/authorization/IamAdministrativePermissions';
import { CustomerIdSchema } from '../../domain/identifiers';
import { ownerCustomerId, readNowMs, readRoleId, toRoleAuditTarget } from './RoleManagementSupport';

export type RemoveUserRoleAssignmentCommand = Readonly<{
    /** The session customer of an already authorized principal; a request can never name another one. */
    customerId: string;
    roleId: string;
    userId: string;
    /** The authorized administrator performing the removal; success events are attributed to them. */
    auditContext: RoleAuditContext;
}>;

/**
 * Removes one User from a customer- or tenant-owned role of the caller's own customer. It does not authorize:
 * the caller must already hold `bc-iam:assignment.write` with fresh proof (the route's guard).
 *
 * The last-administrator rule (ADR-059): when the role is the customer's `customer-iam-admin`, removing the
 * assignment is refused if it would leave the customer without an active administrator, meaning a User who is
 * both active and an active member of the customer. The count and the deletion share one transaction, so two
 * administrators cannot remove each other concurrently. Withdrawing the access of a holder who is already
 * inactive is always allowed, and an administrator may remove themselves while another active one remains.
 * The platform operator's own removal path (`ManageRoleAssignmentsService`) keeps its documented exception.
 *
 * A role of another customer, of the platform, or that does not exist is one and the same `role-not-found`.
 */
export class RemoveUserRoleAssignmentService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: RoleManagementAuditEventFactoryPort
    ) {}

    execute(command: RemoveUserRoleAssignmentCommand) {
        const actor = command?.auditContext?.actor;

        if (
            actor === undefined ||
            actor.id.length === 0 ||
            command.auditContext.origin.length === 0 ||
            (command.auditContext.correlationId !== undefined && command.auditContext.correlationId.length === 0)
        ) {
            throw new TypeError('Role assignment removal command is invalid.');
        }

        const customerId = CustomerIdSchema.parse(command.customerId);
        const auditContext: RoleAssignmentRemovalAuditContext = Object.freeze({ ...command.auditContext, actor });

        return executeAuditedCommand<IamTransactionPort, Readonly<{ roleId: string; userId: string }>>(
            this.unitOfWork,
            transaction => {
                const nowMs = readNowMs(this.clock.now(), 'Role assignment removal');
                const deny = (reasonCode: RoleAssignmentDeletionDenialReason, role?: RoleAuditTarget): never => {
                    throw new IamCommandDenied(
                        reasonCode,
                        this.auditEvents.roleAssignmentDeletionDenied({
                            occurredAtMs: nowMs,
                            context: auditContext,
                            reasonCode,
                            ...(role === undefined ? {} : { role }),
                        })
                    );
                };

                const roleId = readRoleId(command.roleId);
                const userId = command.userId;

                if (roleId === undefined || typeof userId !== 'string' || userId.length === 0 || userId.length > 128) {
                    return deny('invalid-command');
                }

                const role = transaction.roles.findRole(roleId);

                // Never reveal, or audit under this customer, a role that belongs to someone else.
                if (role === undefined || ownerCustomerId(role.scope) !== customerId) {
                    return deny('role-not-found');
                }

                const target = toRoleAuditTarget(role);

                if (!transaction.roles.hasUserRoleAssignment(userId, roleId)) {
                    return deny('assignment-not-found', target);
                }

                const isAdministratorRole =
                    role.scope.kind === 'customer' &&
                    transaction.roles.findRoleIdByScopeAndName(role.scope, CUSTOMER_IAM_ADMIN_ROLE_NAME) === roleId;

                if (isAdministratorRole) {
                    const isActiveAdministrator =
                        transaction.identities.findUserStatus(userId) === 'active' &&
                        transaction.memberships.findCustomerMembership(userId, customerId)?.status === 'active';

                    if (
                        isActiveAdministrator &&
                        transaction.roles.countActiveUserRoleHolders({ roleId, customerId, excludingUserId: userId }) === 0
                    ) {
                        return deny('last-administrator', target);
                    }
                }

                if (!transaction.roles.removeUserRoleAssignment(userId, roleId)) {
                    return deny('assignment-not-found', target);
                }

                return {
                    value: Object.freeze({ roleId, userId }),
                    auditEvent: this.auditEvents.roleAssignmentDeleted({
                        role: target,
                        principalKind: 'user',
                        principalId: userId,
                        occurredAtMs: nowMs,
                        context: auditContext,
                    }),
                };
            }
        );
    }
}
