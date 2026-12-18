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
import type { CustomerMembershipDenialReason, MembershipAuditEventFactoryPort } from '../ports/MembershipAuditEventFactoryPort';
import { CustomerIdSchema } from '../../domain/identifiers';
import { createCustomerMembership, parseMembershipDisplayLabel } from '../../domain/memberships';
import { UuidV7Schema } from '../../types/UuidV7';

export type CreateCustomerMembershipByOperatorCommand = Readonly<{
    userId: string;
    customerId: string;
    /** Optional label this customer gives the member; validated, stored on the membership, never audited. */
    displayLabel?: string;
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    authenticatedOperator: unknown;
    /** `http` when called by an operator route (audit origin); anything else is recorded as `internal`. */
    origin?: OperatorCommandOrigin;
}>;

/**
 * Gives an existing active User an active membership of one active customer, for an active platform operator with
 * strictly fresh (`PT5M`) proof re-derived inside the transaction (ADR-086). A duplicate is refused, not retried.
 * A membership grants no permission: roles are assigned separately, and a login also needs the customer's approved
 * connection and assurance policy. An unauthorized actor is refused without naming the User or the customer.
 */
export class CreateCustomerMembershipByOperatorService {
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

    execute(command: CreateCustomerMembershipByOperatorCommand) {
        const occurredAtMs = readNowMs(this.clock.now(), 'Customer membership');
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
            const target = userId.success && customerId.success ? { userId: userId.data, customerId: customerId.data } : undefined;
            const deny = (reasonCode: CustomerMembershipDenialReason, named = true): never => {
                throw new IamCommandDenied(
                    reasonCode,
                    this.auditEvents.membershipDenied({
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

            const displayLabel = readLabel(command.displayLabel);

            if (target === undefined || displayLabel === null) {
                return deny('invalid-command', false);
            }

            if (transaction.identities.findUserStatus(target.userId) !== 'active') {
                return deny('user-unavailable');
            }

            if (transaction.memberships.findCustomerStatus(target.customerId) !== 'active') {
                return deny('customer-unavailable');
            }

            if (transaction.memberships.findCustomerMembership(target.userId, target.customerId) !== undefined) {
                return deny('membership-already-exists');
            }

            const membership = createCustomerMembership(target.userId, target.customerId, 'active');
            transaction.memberships.createCustomerMembership(membership, occurredAtMs, displayLabel);

            return {
                value: Object.freeze({ userId: target.userId, customerId: target.customerId }),
                auditEvent: this.auditEvents.membershipCreated({
                    ...target,
                    membership,
                    occurredAtMs,
                    context: operatorContext(gate.operatorUserId, origin),
                }),
            };
        });
    }
}

/** `undefined` when no label is given, the normalized label when it is valid, `null` when it is not. */
const readLabel = (value: unknown): string | undefined | null => {
    if (value === undefined) {
        return undefined;
    }

    try {
        return parseMembershipDisplayLabel(value);
    } catch {
        return null;
    }
};
