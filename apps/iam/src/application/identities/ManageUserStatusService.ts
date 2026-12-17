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
} from '../authorization/RoleManagementSupport';
import { executeAuditedCommand, IamCommandDenied } from '../commands/executeAuditedCommand';
import type { AuditEvent } from '../ports/AuditOutboxPort';
import type { ClockPort } from '../ports/ClockPort';
import type { CustomerSessionAuditEventFactoryPort } from '../ports/CustomerSessionAuditEventFactoryPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { UserIdentityAuditEventFactoryPort, UserStatusDenialReason } from '../ports/UserIdentityAuditEventFactoryPort';

export type UserStatusCommand = Readonly<{
    userId: string;
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    authenticatedOperator: unknown;
}>;

export type UserStatusOutcome = Readonly<{ userId: string; outcome: 'changed' | 'unchanged' }>;

/**
 * Suspends or reactivates a User globally (every customer) for an active platform operator with strictly fresh
 * (`PT5M`) proof, because an effective administrator removal can pass through the User (ADR-062). It is an
 * internal, non-HTTP use case: the operator's HTTP authorization is not frozen yet.
 *
 * Suspension, in one transaction: refuses the last usable platform operator (ADR-041, no exception), advances
 * the User's security epoch (which also kills pending customer-selection contexts), revokes every not-yet-revoked
 * session in every customer with its refresh families, then sets the status. Reactivation only sets the status,
 * so it never revives a revoked session. An operator may suspend the last administrator of a customer: the
 * documented controlled-recovery exception that customer administrators do not have. A User already in the
 * requested status is `unchanged` (no write, no event); a `deleted` User never changes.
 */
export class ManageUserStatusService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: UserIdentityAuditEventFactoryPort,
        private readonly sessionAuditEvents: CustomerSessionAuditEventFactoryPort,
        private readonly clockUncertaintyMs: number
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Provider clock uncertainty must be a non-negative safe integer.');
        }
    }

    suspendUser(command: UserStatusCommand) {
        return this.run(command, 'suspended');
    }

    reactivateUser(command: UserStatusCommand) {
        return this.run(command, 'active');
    }

    private run(command: UserStatusCommand, target: 'active' | 'suspended') {
        return executeAuditedCommand<IamTransactionPort, UserStatusOutcome>(this.unitOfWork, transaction => {
            const nowMs = readNowMs(this.clock.now(), 'User status management');
            const gate = gateRoleManagementOperator(
                transaction,
                command?.authenticatedOperator,
                nowMs,
                this.clockUncertaintyMs
            );
            const deny = (reasonCode: UserStatusDenialReason, userId?: string): never => {
                throw new IamCommandDenied(
                    reasonCode,
                    this.auditEvents.userStatusChangeDenied({
                        occurredAtMs: nowMs,
                        context: denialContext(gate),
                        reasonCode,
                        ...(userId === undefined ? {} : { userId }),
                    })
                );
            };

            if (gate.operatorUserId === undefined) {
                return deny('actor-not-authorized');
            }

            const userId = command.userId;

            if (typeof userId !== 'string' || userId.length === 0 || userId.length > 128) {
                return deny('invalid-command');
            }

            const status = transaction.identities.findUserStatus(userId);

            if (status === undefined) {
                return deny('user-not-found');
            }

            if (status === 'deleted') {
                return deny('user-unavailable', userId);
            }

            if (status === target) {
                return { value: Object.freeze({ userId, outcome: 'unchanged' as const }) };
            }

            const context = operatorContext(gate.operatorUserId);
            const input = { userId, occurredAtMs: nowMs, context };

            if (target === 'active') {
                this.changeStatus(transaction, userId, 'suspended', 'active', nowMs);

                return {
                    value: Object.freeze({ userId, outcome: 'changed' as const }),
                    auditEvent: this.auditEvents.userReactivated(input),
                };
            }

            if (
                transaction.platformOperators.findPlatformOperatorStatus(userId) === 'active' &&
                transaction.platformOperators.countActivePlatformOperators({ excludingUserId: userId }) === 0
            ) {
                return deny('last-platform-operator', userId);
            }

            const epoch = transaction.identities.findUserSecurityEpoch(userId);

            // Only an active User's epoch can advance, so this precedes the status change.
            if (epoch === undefined || transaction.identities.advanceUserSecurityEpoch(userId, epoch, nowMs) === undefined) {
                throw new Error('User security epoch could not be advanced inside its transaction.');
            }

            const revokedCustomers = transaction.sessions.revokeActiveSessionsForUser({ userId, revokedAtMs: nowMs });

            this.changeStatus(transaction, userId, 'active', 'suspended', nowMs);

            const events: AuditEvent[] = [this.auditEvents.userSuspended(input)];

            for (const customerId of revokedCustomers) {
                events.push(this.sessionAuditEvents.customerSessionRevoked({ userId, customerId, occurredAtMs: nowMs, context }));
            }

            return { value: Object.freeze({ userId, outcome: 'changed' as const }), auditEvents: Object.freeze(events) };
        });
    }

    private changeStatus(
        transaction: IamTransactionPort,
        userId: string,
        from: 'active' | 'suspended',
        to: 'active' | 'suspended',
        updatedAtMs: number
    ): void {
        // The status was read in this same transaction, so a failed compare-and-set is a broken invariant.
        if (!transaction.identities.changeUserStatus({ userId, from, to, updatedAtMs })) {
            throw new Error('User status could not be changed inside its transaction.');
        }
    }
}
