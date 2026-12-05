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
import type { CustomerSessionAuditContext, CustomerSessionAuditEventFactoryPort } from '../ports/CustomerSessionAuditEventFactoryPort';

export interface RevokeCustomerSessionCommand {
    readonly sessionId: string;
    readonly auditContext: CustomerSessionAuditContext;
}

type CustomerSessionRevocationResult =
    | Readonly<{ status: 'revoked' }>
    | Readonly<{ status: 'already-revoked' }>;

/** Internal session revoker; it does not authenticate or authorize its caller and is not exposed over HTTP. */
export class RevokeCustomerSessionService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: CustomerSessionAuditEventFactoryPort
    ) {}

    execute(command: RevokeCustomerSessionCommand) {
        if (
            command.sessionId.length === 0 ||
            command.auditContext.origin.length === 0 ||
            (command.auditContext.actor !== undefined &&
                (command.auditContext.actor.kind.length === 0 || command.auditContext.actor.id.length === 0)) ||
            (command.auditContext.correlationId !== undefined && command.auditContext.correlationId.length === 0)
        ) {
            throw new TypeError('Customer session revocation command is invalid.');
        }

        return executeAuditedCommand<IamTransactionPort, CustomerSessionRevocationResult>(this.unitOfWork, transaction => {
            const occurredAtMs = this.clock.now() * 1_000;

            if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
                throw new RangeError('Customer session revocation clock value is invalid.');
            }

            const session = transaction.sessions.findCustomerSession(command.sessionId);
            const outcome = transaction.sessions.revokeCustomerSession(command.sessionId, occurredAtMs);

            if (outcome.status === 'not-found') {
                throw new IamCommandDenied(
                    'session-not-found',
                    this.auditEvents.customerSessionRevocationDenied({
                        occurredAtMs,
                        context: command.auditContext,
                        reasonCode: 'session-not-found',
                    })
                );
            }

            if (outcome.status === 'already-revoked') {
                return { value: Object.freeze({ status: 'already-revoked' as const }) };
            }

            if (session === undefined) {
                throw new Error('Revoked customer session could not be read inside its transaction.');
            }

            return {
                value: Object.freeze({ status: 'revoked' as const }),
                auditEvent: this.auditEvents.customerSessionRevoked({
                    userId: session.userId,
                    customerId: session.customerId,
                    occurredAtMs,
                    context: command.auditContext,
                }),
            };
        });
    }
}
