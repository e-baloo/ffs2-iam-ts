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

import {
    denialContext,
    gateRoleManagementOperator,
    operatorContext,
    readNowMs,
    readOperatorCommandOrigin,
    type OperatorCommandOrigin,
} from '../authorization/RoleManagementSupport';
import { executeAuditedCommand, IamCommandDenied } from '../commands/executeAuditedCommand';
import type { ClockPort } from '../ports/ClockPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { MembershipAuditEventFactoryPort, TenantMembershipDenialReason } from '../ports/MembershipAuditEventFactoryPort';
import { CustomerIdSchema, TenantIdSchema } from '../../domain/identifiers';
import { createTenantMembership } from '../../domain/memberships';
import { createTenantKey } from '../../domain/organization';
import { UuidV7Schema } from '../../types/UuidV7';

export type CreateTenantMembershipByOperatorCommand = Readonly<{
    userId: string;
    customerId: string;
    tenantId: string;
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    authenticatedOperator: unknown;
    /** `http` when called by an operator route (audit origin); anything else is recorded as `internal`. */
    origin?: OperatorCommandOrigin;
}>;

/**
 * Gives an existing active User a membership of one active tenant, for an active platform operator with strictly
 * fresh (`PT5M`) proof re-derived inside the transaction (ADR-086). The User must already hold an active membership
 * of the tenant's customer. A duplicate is refused, not retried, and an unauthorized actor is refused without naming
 * the User, the customer or the tenant.
 */
export class CreateTenantMembershipByOperatorService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: MembershipAuditEventFactoryPort,
        private readonly clockUncertaintyMs: number
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Provider clock uncertainty must be a non-negative safe integer.');
        }
    }

    execute(command: CreateTenantMembershipByOperatorCommand) {
        const occurredAtMs = readNowMs(this.clock.now(), 'Tenant membership');
        const origin = readOperatorCommandOrigin(command?.origin);

        return executeAuditedCommand(this.unitOfWork, transaction => {
            const gate = gateRoleManagementOperator(
                transaction,
                command?.authenticatedOperator,
                occurredAtMs,
                this.clockUncertaintyMs
            );
            const userId = UuidV7Schema.safeParse(command?.userId);
            const customerId = CustomerIdSchema.safeParse(command?.customerId);
            const tenantId = TenantIdSchema.safeParse(command?.tenantId);
            const target =
                userId.success && customerId.success && tenantId.success
                    ? { userId: userId.data, customerId: customerId.data, tenantId: tenantId.data }
                    : undefined;
            const deny = (reasonCode: TenantMembershipDenialReason, named = true): never => {
                throw new IamCommandDenied(
                    reasonCode,
                    this.auditEvents.tenantMembershipDenied({
                        occurredAtMs,
                        context: denialContext(gate, origin),
                        reasonCode,
                        ...(named && target !== undefined ? target : {}),
                    })
                );
            };

            if (gate.operatorUserId === undefined) {
                return deny('actor-not-authorized', false);
            }

            if (target === undefined) {
                return deny('invalid-command', false);
            }

            const key = createTenantKey(target.customerId, target.tenantId);

            if (transaction.identities.findUserStatus(target.userId) !== 'active') {
                return deny('user-unavailable');
            }

            if (transaction.memberships.findCustomerStatus(target.customerId) !== 'active') {
                return deny('customer-unavailable');
            }

            if (transaction.memberships.findCustomerMembership(target.userId, target.customerId)?.status !== 'active') {
                return deny('customer-membership-unavailable');
            }

            if (transaction.memberships.findTenantStatus(key) !== 'active') {
                return deny('tenant-unavailable');
            }

            if (transaction.memberships.findTenantMembership(target.userId, key) !== undefined) {
                return deny('tenant-membership-already-exists');
            }

            const membership = createTenantMembership(target.userId, key);
            transaction.memberships.createTenantMembership(membership, occurredAtMs);

            return {
                value: Object.freeze({ ...target }),
                auditEvent: this.auditEvents.tenantMembershipCreated({
                    ...target,
                    membership,
                    occurredAtMs,
                    context: operatorContext(gate.operatorUserId, origin),
                }),
            };
        });
    }
}
