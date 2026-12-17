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
    RoleAssignmentAuditContext,
    RoleAssignmentCreationDenialReason,
    RoleAuditContext,
    RoleAuditTarget,
    RoleManagementAuditEventFactoryPort,
} from '../ports/RoleManagementAuditEventFactoryPort';
import { CustomerIdSchema } from '../../domain/identifiers';
import { resolveAssignmentAvailability } from './ManageRoleAssignmentsService';
import { ownerCustomerId, readNowMs, readRoleId, toRoleAuditTarget } from './RoleManagementSupport';

export type AssignUserRoleCommand = Readonly<{
    /** The session customer of an already authorized principal; a request can never name another one. */
    customerId: string;
    roleId: string;
    userId: string;
    /** The authorized administrator performing the change; success events are attributed to them. */
    auditContext: RoleAuditContext;
}>;

export type AssignUserRoleOutcome = Readonly<{ roleId: string; userId: string; outcome: 'assigned' | 'unchanged' }>;

/**
 * Gives one User of the caller's own customer a customer- or tenant-owned role of that customer (ADR-060). It does
 * not authorize: the caller must already hold `bc-iam:assignment.write` with fresh proof (the route's guard).
 * Any role of the customer may be given, including the administrator role and to the caller themselves.
 *
 * Idempotent: a User who already holds the role is `unchanged`, with no write and no event. A role of another
 * customer, of the platform or unknown is `role-not-found`; a User who is unknown or not a member of this
 * customer is `principal-not-found`, so neither can be probed across customers. A known member who cannot
 * receive the role is `principal-unavailable` (suspended User) or `scope-unavailable` (suspended membership,
 * inactive customer or tenant, no tenant membership for a tenant role).
 */
export class AssignUserRoleService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: RoleManagementAuditEventFactoryPort
    ) {}

    execute(command: AssignUserRoleCommand) {
        const actor = command?.auditContext?.actor;

        if (
            actor === undefined ||
            actor.id.length === 0 ||
            command.auditContext.origin.length === 0 ||
            (command.auditContext.correlationId !== undefined && command.auditContext.correlationId.length === 0)
        ) {
            throw new TypeError('Role assignment command is invalid.');
        }

        const customerId = CustomerIdSchema.parse(command.customerId);
        const auditContext: RoleAssignmentAuditContext = Object.freeze({ ...command.auditContext, actor });

        return executeAuditedCommand<IamTransactionPort, AssignUserRoleOutcome>(this.unitOfWork, transaction => {
            const nowMs = readNowMs(this.clock.now(), 'Role assignment');
            const deny = (
                reasonCode: RoleAssignmentCreationDenialReason,
                detail: Readonly<{ role?: RoleAuditTarget; userId?: string }> = {}
            ): never => {
                throw new IamCommandDenied(
                    reasonCode,
                    this.auditEvents.roleAssignmentCreationDenied({
                        occurredAtMs: nowMs,
                        context: auditContext,
                        reasonCode,
                        ...(detail.role === undefined ? {} : { role: detail.role }),
                        ...(detail.userId === undefined
                            ? {}
                            : { principal: Object.freeze({ principalKind: 'user' as const, principalId: detail.userId }) }),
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

            // Unknown Users and Users of other customers look the same, and are never recorded in the denial.
            if (
                transaction.identities.findUserStatus(userId) === undefined ||
                transaction.memberships.findCustomerMembership(userId, customerId) === undefined
            ) {
                return deny('principal-not-found', { role: target });
            }

            if (transaction.roles.hasUserRoleAssignment(userId, roleId)) {
                return { value: Object.freeze({ roleId, userId, outcome: 'unchanged' as const }) };
            }

            const availability = resolveAssignmentAvailability(transaction, role.scope, { kind: 'user', userId });

            if (availability !== 'available') {
                return deny(availability, { role: target, userId });
            }

            transaction.roles.assignRoleToUser({ userId, roleId, scope: role.scope, createdAtMs: nowMs });

            return {
                value: Object.freeze({ roleId, userId, outcome: 'assigned' as const }),
                auditEvent: this.auditEvents.roleAssignmentCreated({
                    role: target,
                    principalKind: 'user',
                    principalId: userId,
                    occurredAtMs: nowMs,
                    context: auditContext,
                }),
            };
        });
    }
}
