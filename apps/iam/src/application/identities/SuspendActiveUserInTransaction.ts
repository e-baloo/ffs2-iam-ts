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

import type { AuditEvent } from '../ports/AuditOutboxPort';
import type { CustomerSessionAuditEventFactoryPort } from '../ports/CustomerSessionAuditEventFactoryPort';
import type { IamTransactionPort } from '../ports/IamTransactionPort';
import type { OperatorSessionAuditEventFactoryPort } from '../ports/OperatorSessionAuditEventFactoryPort';
import type {
    UserIdentityAuditEventFactoryPort,
    UserIdentityProvisioningAuditContext,
} from '../ports/UserIdentityAuditEventFactoryPort';

/**
 * Suspends an `active` User inside the caller's transaction: advances the security epoch (which also kills
 * pending customer-selection contexts), revokes every not-yet-revoked session in every customer and every global
 * operator session, each with its refresh families, then sets the status. The epoch must advance first because only an active User's epoch can advance.
 * Returns the success evidence to commit atomically, or throws if the caller broke the "read in this same
 * transaction" invariant. Policy (who may suspend, last-operator rule) belongs to the callers.
 */
export const suspendActiveUserInTransaction = (
    transaction: IamTransactionPort,
    input: Readonly<{
        userId: string;
        nowMs: number;
        context: UserIdentityProvisioningAuditContext;
        reasonCode?: 'provider-account-disabled';
    }>,
    auditEvents: UserIdentityAuditEventFactoryPort,
    sessionAuditEvents: CustomerSessionAuditEventFactoryPort,
    operatorSessionAuditEvents: OperatorSessionAuditEventFactoryPort
): readonly AuditEvent[] => {
    const { userId, nowMs, context } = input;
    const epoch = transaction.identities.findUserSecurityEpoch(userId);

    if (epoch === undefined || transaction.identities.advanceUserSecurityEpoch(userId, epoch, nowMs) === undefined) {
        throw new Error('User security epoch could not be advanced inside its transaction.');
    }

    const revokedCustomers = transaction.sessions.revokeActiveSessionsForUser({ userId, revokedAtMs: nowMs });
    const revokedOperatorSessions = transaction.operatorSessions.revokeActiveOperatorSessionsForUser({
        userId,
        revokedAtMs: nowMs,
    });

    // The status was read in this same transaction, so a failed compare-and-set is a broken invariant.
    if (!transaction.identities.changeUserStatus({ userId, from: 'active', to: 'suspended', updatedAtMs: nowMs })) {
        throw new Error('User status could not be changed inside its transaction.');
    }

    const events: AuditEvent[] = [
        auditEvents.userSuspended({
            userId,
            occurredAtMs: nowMs,
            context,
            ...(input.reasonCode === undefined ? {} : { reasonCode: input.reasonCode }),
        }),
    ];

    for (const customerId of revokedCustomers) {
        events.push(sessionAuditEvents.customerSessionRevoked({ userId, customerId, occurredAtMs: nowMs, context }));
    }

    for (let index = 0; index < revokedOperatorSessions; index += 1) {
        events.push(operatorSessionAuditEvents.operatorSessionRevoked({ userId, occurredAtMs: nowMs, context }));
    }

    return Object.freeze(events);
};
