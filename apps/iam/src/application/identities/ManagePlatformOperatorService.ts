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
import type { AuditEvent } from '../ports/AuditOutboxPort';
import type { ClockPort } from '../ports/ClockPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { OperatorSessionAuditEventFactoryPort } from '../ports/OperatorSessionAuditEventFactoryPort';
import type {
    PlatformOperatorBindingAuditEventFactoryPort,
    PlatformOperatorBindingDenialReason,
} from '../ports/PlatformOperatorBindingAuditEventFactoryPort';

export type PlatformOperatorBindingCommand = Readonly<{
    /** The User whose operator binding changes; always from the route path, never from the token. */
    userId: string;
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    authenticatedOperator: unknown;
    /** `http` when called by an operator route (audit origin); anything else is recorded as `internal`. */
    origin?: OperatorCommandOrigin;
}>;

export type PlatformOperatorBindingOutcome = Readonly<{ userId: string; outcome: 'changed' | 'unchanged' }>;

/**
 * Grants and revokes the platform-operator binding of a User for an active platform operator with strictly fresh
 * (`PT5M`) proof (ADR-067). Internal and non-HTTP: the operator HTTP routes do not expose it yet.
 *
 * Grant needs an `active` User and either inserts the binding or reactivates a revoked one (the row, and so its
 * creation time, is kept; the history lives in the audit trail). A binding already active is `unchanged`.
 * Revoke, in one transaction, refuses the last usable operator (an active binding of an active User, ADR-041, no
 * exception, self-revocation included), marks the binding revoked and revokes every operator session of the User
 * with its refresh families, one `session.operator.revoked` event per session. Customer sessions and the User's
 * security epoch are untouched: the binding grants no customer permission. Revoking a User who holds no active
 * binding is `unchanged`; an unknown User is denied. Each success commits its audit evidence atomically.
 */
export class ManagePlatformOperatorService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: PlatformOperatorBindingAuditEventFactoryPort,
        private readonly operatorSessionAuditEvents: OperatorSessionAuditEventFactoryPort,
        /** Maximum provider-to-IAM clock uncertainty used by the strict proof freshness predicate. */
        private readonly clockUncertaintyMs: number
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Provider clock uncertainty must be a non-negative safe integer.');
        }
    }

    grantOperator(command: PlatformOperatorBindingCommand) {
        return this.run(command, 'grant');
    }

    revokeOperator(command: PlatformOperatorBindingCommand) {
        return this.run(command, 'revoke');
    }

    private run(command: PlatformOperatorBindingCommand, change: 'grant' | 'revoke') {
        return executeAuditedCommand<IamTransactionPort, PlatformOperatorBindingOutcome>(this.unitOfWork, transaction => {
            const nowMs = readNowMs(this.clock.now(), 'Platform operator management');
            const gate = gateRoleManagementOperator(
                transaction,
                command?.authenticatedOperator,
                nowMs,
                this.clockUncertaintyMs
            );
            const origin = readOperatorCommandOrigin(command?.origin);
            const deny = (reasonCode: PlatformOperatorBindingDenialReason, userId?: string): never => {
                throw new IamCommandDenied(
                    reasonCode,
                    this.auditEvents.operatorChangeDenied({
                        occurredAtMs: nowMs,
                        context: denialContext(gate, origin),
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

            const userStatus = transaction.identities.findUserStatus(userId);

            if (userStatus === undefined) {
                return deny('user-not-found');
            }

            const input = { userId, occurredAtMs: nowMs, context: operatorContext(gate.operatorUserId, origin) };

            if (change === 'grant') {
                if (userStatus !== 'active') {
                    return deny('user-unavailable', userId);
                }

                return transaction.platformOperators.grantPlatformOperatorBinding(userId, nowMs) === 'unchanged'
                    ? { value: Object.freeze({ userId, outcome: 'unchanged' as const }) }
                    : {
                          value: Object.freeze({ userId, outcome: 'changed' as const }),
                          auditEvent: this.auditEvents.operatorGranted(input),
                      };
            }

            if (transaction.platformOperators.findPlatformOperatorStatus(userId) !== 'active') {
                return { value: Object.freeze({ userId, outcome: 'unchanged' as const }) };
            }

            // Only a usable operator counts toward the rule: dropping an unusable (suspended) one costs nothing.
            if (
                userStatus === 'active' &&
                transaction.platformOperators.countActivePlatformOperators({ excludingUserId: userId }) === 0
            ) {
                return deny('last-platform-operator', userId);
            }

            // The status was read in this same transaction, so anything but a revocation is a broken invariant.
            if (transaction.platformOperators.revokePlatformOperatorBinding(userId, nowMs) !== 'revoked') {
                throw new Error('Platform operator binding could not be revoked inside its transaction.');
            }

            const revokedSessions = transaction.operatorSessions.revokeActiveOperatorSessionsForUser({
                userId,
                revokedAtMs: nowMs,
            });
            const events: AuditEvent[] = [this.auditEvents.operatorRevoked(input)];

            for (let index = 0; index < revokedSessions; index += 1) {
                events.push(this.operatorSessionAuditEvents.operatorSessionRevoked(input));
            }

            return { value: Object.freeze({ userId, outcome: 'changed' as const }), auditEvents: Object.freeze(events) };
        });
    }
}
