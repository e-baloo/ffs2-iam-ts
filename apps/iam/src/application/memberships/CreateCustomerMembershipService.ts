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
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { MembershipAuditContext, MembershipAuditEventFactoryPort } from '../ports/MembershipAuditEventFactoryPort';
import { parseCustomerId } from '../../domain/identifiers';
import { createCustomerMembership, parseMembershipDisplayLabel } from '../../domain/memberships';

export type CreateCustomerMembershipCommand = {
    readonly userId: string;
    readonly customerId: string;
    /** Optional display label chosen by this customer; validated, stored on the membership, never audited. */
    readonly displayLabel?: string;
    readonly auditContext: MembershipAuditContext;
};

/**
 * First persistent membership slice. It is not an HTTP use case and does not
 * replace caller authentication, operator/RBAC checks, or the final event catalog.
 */
export class CreateCustomerMembershipService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: MembershipAuditEventFactoryPort
    ) {}

    execute(command: CreateCustomerMembershipCommand) {
        if (
            command.userId.length === 0 ||
            command.auditContext.origin.length === 0 ||
            (command.auditContext.actor !== undefined &&
                (command.auditContext.actor.kind.length === 0 || command.auditContext.actor.id.length === 0)) ||
            (command.auditContext.correlationId !== undefined && command.auditContext.correlationId.length === 0)
        ) {
            throw new TypeError('Customer membership command is invalid.');
        }

        const customerId = parseCustomerId(command.customerId);
        const displayLabel = command.displayLabel === undefined ? undefined : parseMembershipDisplayLabel(command.displayLabel);
        const occurredAtMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
            throw new RangeError('Customer membership clock value is invalid.');
        }

        const auditInput = Object.freeze({
            userId: command.userId,
            customerId,
            occurredAtMs,
            context: command.auditContext,
        });

        return executeAuditedCommand(this.unitOfWork, transaction => {
            const userStatus = transaction.identities.findUserStatus(command.userId);

            if (userStatus !== 'active') {
                throw new IamCommandDenied(
                    'user-unavailable',
                    this.auditEvents.membershipDenied({ ...auditInput, reasonCode: 'user-unavailable' })
                );
            }

            const customerStatus = transaction.memberships.findCustomerStatus(customerId);

            if (customerStatus !== 'active') {
                throw new IamCommandDenied(
                    'customer-unavailable',
                    this.auditEvents.membershipDenied({ ...auditInput, reasonCode: 'customer-unavailable' })
                );
            }

            if (transaction.memberships.findCustomerMembership(command.userId, customerId) !== undefined) {
                throw new IamCommandDenied(
                    'membership-already-exists',
                    this.auditEvents.membershipDenied({ ...auditInput, reasonCode: 'membership-already-exists' })
                );
            }

            const membership = createCustomerMembership(command.userId, customerId, 'active');
            transaction.memberships.createCustomerMembership(membership, occurredAtMs, displayLabel);

            return {
                value: membership,
                auditEvent: this.auditEvents.membershipCreated({ ...auditInput, membership }),
            };
        });
    }
}
