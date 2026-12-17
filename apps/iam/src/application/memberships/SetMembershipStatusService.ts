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
import {
    findCustomerAdministratorRoleId,
    wouldLeaveNoActiveAdministrator,
} from '../authorization/LastAdministratorRule';
import type { AuditEvent } from '../ports/AuditOutboxPort';
import type { ClockPort } from '../ports/ClockPort';
import type { CustomerSessionAuditEventFactoryPort } from '../ports/CustomerSessionAuditEventFactoryPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { MembershipAuditContext, MembershipAuditEventFactoryPort } from '../ports/MembershipAuditEventFactoryPort';
import { parseCustomerId } from '../../domain/identifiers';

export type SetMembershipStatusCommand = Readonly<{
    /** The session customer of an already authorized principal; a request can never name another one. */
    customerId: string;
    userId: string;
    status: 'active' | 'suspended';
    auditContext: MembershipAuditContext;
}>;

export type SetMembershipStatusOutcome = 'changed' | 'unchanged';

/**
 * Suspends or reactivates one User's membership in the caller's customer (ADR-061). It does not authorize: the
 * caller must already hold `bc-iam:membership.write` with fresh proof (the route's guard), because suspending an
 * administrator is an effective administrator removal.
 *
 * Suspending first applies the last-administrator rule: it is refused when the member is the customer's last
 * active administrator. It then, in the same transaction, revokes every not-yet-revoked session the User has in
 * this customer (and only this customer; the global security epoch is untouched), so that reactivation can never
 * revive an old session. Each revoked session has its own audit event. Reactivation changes only the status.
 * A membership already in the requested status is `unchanged`: no write, no revocation, no event. A User who is
 * not a member of this customer is `membership-not-found`, indistinguishable from an unknown User.
 */
export class SetMembershipStatusService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: MembershipAuditEventFactoryPort,
        private readonly sessionAuditEvents: CustomerSessionAuditEventFactoryPort
    ) {}

    execute(command: SetMembershipStatusCommand) {
        if (
            typeof command?.userId !== 'string' ||
            command.userId.length === 0 ||
            (command.status !== 'active' && command.status !== 'suspended') ||
            command.auditContext.origin.length === 0 ||
            (command.auditContext.actor !== undefined &&
                (command.auditContext.actor.kind.length === 0 || command.auditContext.actor.id.length === 0)) ||
            (command.auditContext.correlationId !== undefined && command.auditContext.correlationId.length === 0)
        ) {
            throw new TypeError('Membership status command is invalid.');
        }

        const customerId = parseCustomerId(command.customerId);
        const occurredAtMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
            throw new RangeError('Membership status clock value is invalid.');
        }

        const auditInput = Object.freeze({
            userId: command.userId,
            customerId,
            occurredAtMs,
            context: command.auditContext,
        });

        return executeAuditedCommand<IamTransactionPort, SetMembershipStatusOutcome>(this.unitOfWork, transaction => {
            const deny = (reasonCode: 'membership-not-found' | 'last-administrator'): never => {
                throw new IamCommandDenied(
                    reasonCode,
                    this.auditEvents.membershipStatusChangeDenied({ ...auditInput, reasonCode })
                );
            };

            const current = transaction.memberships.findCustomerMembership(command.userId, customerId);

            if (current === undefined) {
                return deny('membership-not-found');
            }

            if (current.status === command.status) {
                return { value: 'unchanged' as const };
            }

            if (command.status === 'suspended') {
                const administratorRoleId = findCustomerAdministratorRoleId(transaction, customerId);

                if (
                    administratorRoleId !== undefined &&
                    wouldLeaveNoActiveAdministrator(transaction, {
                        customerId,
                        administratorRoleId,
                        userId: command.userId,
                    })
                ) {
                    return deny('last-administrator');
                }
            }

            const outcome = transaction.memberships.setCustomerMembershipStatus({
                userId: command.userId,
                customerId,
                status: command.status,
                updatedAtMs: occurredAtMs,
            });

            if (outcome !== 'changed') {
                // The membership was read in this same transaction, so any other outcome is a broken invariant.
                throw new Error('Customer membership status could not be changed inside its transaction.');
            }

            if (command.status === 'active') {
                return { value: 'changed' as const, auditEvent: this.auditEvents.membershipReactivated(auditInput) };
            }

            const revokedSessions = transaction.sessions.revokeActiveCustomerSessionsForUserInCustomer({
                userId: command.userId,
                customerId,
                revokedAtMs: occurredAtMs,
            });
            const events: AuditEvent[] = [this.auditEvents.membershipSuspended(auditInput)];

            for (let index = 0; index < revokedSessions; index += 1) {
                events.push(this.sessionAuditEvents.customerSessionRevoked(auditInput));
            }

            return { value: 'changed' as const, auditEvents: Object.freeze(events) };
        });
    }
}
