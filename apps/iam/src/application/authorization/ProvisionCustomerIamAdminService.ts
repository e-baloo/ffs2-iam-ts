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
import type { AuditEvent } from '../ports/AuditOutboxPort';
import type { ClockPort } from '../ports/ClockPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type {
    RoleAssignmentCreationDenialReason,
    RoleAuditTarget,
    RoleManagementAuditEventFactoryPort,
} from '../ports/RoleManagementAuditEventFactoryPort';
import type { UuidV7Port } from '../ports/UuidV7Port';
import type { AuthorizationScope } from '../../domain/authorization/AuthorizationScope';
import {
    CUSTOMER_IAM_ADMIN_PERMISSION_IDS,
    CUSTOMER_IAM_ADMIN_ROLE_NAME,
} from '../../domain/authorization/IamAdministrativePermissions';
import { CustomerIdSchema } from '../../domain/identifiers';
import { resolveAssignmentAvailability } from './ManageRoleAssignmentsService';
import {
    denialContext,
    gateRoleManagementOperator,
    operatorContext,
    readNowMs,
    readOperatorCommandOrigin,
    type OperatorCommandOrigin,
    toAuditScope,
    toRoleAuditTarget,
} from './RoleManagementSupport';

export type ProvisionCustomerIamAdminCommand = Readonly<{
    customerId: string;
    userId: string;
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    authenticatedOperator: unknown;
    /** `http` when called by the operator route (audit origin); anything else is recorded as `internal`. */
    origin?: OperatorCommandOrigin;
}>;

export type ProvisionedCustomerIamAdmin = Readonly<{ roleId: string; userId: string; roleCreated: boolean }>;

/**
 * Makes an existing User an administrator of one customer: the only way to obtain the built-in `bc-iam`
 * permissions, which role management cannot grant because they belong to no imported catalog. It runs for an
 * active platform operator with strictly fresh (`PT5M`) proof, because it is a role assignment.
 *
 * In one transaction it creates the customer's reserved `customer-iam-admin` role with exactly the frozen
 * permission set when the customer has none yet, then assigns it to the User, who must already be active and an
 * active member of the customer. It reuses the existing role audit events, so nothing is written without them.
 * Further administrators are added by calling it again; nothing here removes or changes anyone's access.
 */
export class ProvisionCustomerIamAdminService {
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

    provision(command: ProvisionCustomerIamAdminCommand) {
        return executeAuditedCommand<IamTransactionPort, ProvisionedCustomerIamAdmin>(this.unitOfWork, transaction => {
            const nowMs = this.readNowMs();
            const gate = gateRoleManagementOperator(
                transaction,
                command?.authenticatedOperator,
                nowMs,
                this.clockUncertaintyMs
            );
            const origin = readOperatorCommandOrigin(command?.origin);
            const deny = (
                reasonCode: RoleAssignmentCreationDenialReason,
                detail: Readonly<{ role?: RoleAuditTarget; userId?: string }> = {}
            ): never => {
                throw new IamCommandDenied(
                    reasonCode,
                    this.auditEvents.roleAssignmentCreationDenied({
                        occurredAtMs: this.readNowMs(),
                        context: denialContext(gate, origin),
                        reasonCode,
                        ...(detail.role === undefined ? {} : { role: detail.role }),
                        ...(detail.userId === undefined
                            ? {}
                            : { principal: Object.freeze({ principalKind: 'user' as const, principalId: detail.userId }) }),
                    })
                );
            };

            if (gate.operatorUserId === undefined) {
                return deny('actor-not-authorized');
            }

            const customerId = CustomerIdSchema.safeParse(command.customerId);
            const userId = command.userId;

            if (!customerId.success || typeof userId !== 'string' || userId.length === 0 || userId.length > 128) {
                return deny('invalid-command');
            }

            const scope: AuthorizationScope = Object.freeze({ kind: 'customer' as const, customerId: customerId.data });
            const availability = resolveAssignmentAvailability(transaction, scope, { kind: 'user', userId });

            if (availability !== 'available') {
                return deny(availability, availability === 'principal-unavailable' ? {} : { userId });
            }

            const existingRoleId = transaction.roles.findRoleIdByScopeAndName(scope, CUSTOMER_IAM_ADMIN_ROLE_NAME);
            const events: AuditEvent[] = [];
            let roleId: string;

            if (existingRoleId === undefined) {
                roleId = this.uuidV7.generate();
                transaction.roles.createRole({
                    roleId,
                    name: CUSTOMER_IAM_ADMIN_ROLE_NAME,
                    scope,
                    permissionIds: CUSTOMER_IAM_ADMIN_PERMISSION_IDS,
                    deniedPermissionIds: [],
                    createdAtMs: nowMs,
                });

                const role: RoleAuditTarget = Object.freeze({ roleId, scope: toAuditScope(scope) });
                const context = operatorContext(gate.operatorUserId, origin);

                events.push(this.auditEvents.roleCreated({ role, occurredAtMs: nowMs, context }));

                for (const permissionId of CUSTOMER_IAM_ADMIN_PERMISSION_IDS) {
                    events.push(this.auditEvents.rolePermissionAdded({ role, permissionId, occurredAtMs: nowMs, context }));
                }
            } else {
                const existingRole = transaction.roles.findRole(existingRoleId);

                if (existingRole === undefined) {
                    return deny('role-not-found');
                }

                const role = toRoleAuditTarget(existingRole);
                const held = new Set(existingRole.permissionIds);

                // Other rules a customer added to its admin role are its own business; losing a frozen one is not.
                if (
                    CUSTOMER_IAM_ADMIN_PERMISSION_IDS.some(permissionId => !held.has(permissionId)) ||
                    (existingRole.deniedPermissionIds ?? []).some(permissionId =>
                        CUSTOMER_IAM_ADMIN_PERMISSION_IDS.includes(permissionId)
                    )
                ) {
                    return deny('role-conflict', { role });
                }

                if (transaction.roles.hasUserRoleAssignment(userId, existingRoleId)) {
                    return deny('assignment-already-exists', { role, userId });
                }

                roleId = existingRoleId;
            }

            transaction.roles.assignRoleToUser({ userId, roleId, scope, createdAtMs: nowMs });
            events.push(
                this.auditEvents.roleAssignmentCreated({
                    role: Object.freeze({ roleId, scope: toAuditScope(scope) }),
                    principalKind: 'user',
                    principalId: userId,
                    occurredAtMs: nowMs,
                    context: operatorContext(gate.operatorUserId, origin),
                })
            );

            return {
                value: Object.freeze({ roleId, userId, roleCreated: existingRoleId === undefined }),
                auditEvents: Object.freeze(events),
            };
        });
    }

    private readNowMs(): number {
        return readNowMs(this.clock.now(), 'Customer IAM admin provisioning');
    }
}
