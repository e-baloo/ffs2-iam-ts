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
import type {
    CustomerSessionAuditContext,
    CustomerSessionAuditEventFactoryPort,
} from '../ports/CustomerSessionAuditEventFactoryPort';
import { parseCustomerId } from '../../domain/identifiers';

export interface CreateCustomerSessionCommand {
    readonly sessionId: string;
    readonly userId: string;
    readonly customerId: string;
    readonly idleTimeoutMs: number;
    /** Absolute deadline is resolved before the transaction and is never rebased here. */
    readonly absoluteExpiresAtMs: number;
    readonly auditContext: CustomerSessionAuditContext;
}

/**
 * Internal application slice for creating a customer session with already
 * resolved deadlines. It does not authenticate/authorize its caller, validate
 * OIDC/passkey proof, select a customer, or issue any bearer/refresh token.
 */
export class CreateCustomerSessionService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: CustomerSessionAuditEventFactoryPort
    ) {}

    execute(command: CreateCustomerSessionCommand) {
        if (
            command.sessionId.length === 0 ||
            command.userId.length === 0 ||
            command.customerId.length === 0 ||
            !Number.isSafeInteger(command.idleTimeoutMs) ||
            command.idleTimeoutMs < 1 ||
            !Number.isSafeInteger(command.absoluteExpiresAtMs) ||
            command.absoluteExpiresAtMs < 0 ||
            command.auditContext.origin.length === 0 ||
            (command.auditContext.actor !== undefined &&
                (command.auditContext.actor.kind.length === 0 || command.auditContext.actor.id.length === 0)) ||
            (command.auditContext.correlationId !== undefined && command.auditContext.correlationId.length === 0)
        ) {
            throw new TypeError('Customer session creation command is invalid.');
        }

        const customerId = parseCustomerId(command.customerId);

        return executeAuditedCommand(this.unitOfWork, transaction => {
            const occurredAtMs = this.clock.now() * 1_000;

            if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
                throw new RangeError('Customer session creation clock value is invalid.');
            }

            const auditInput = Object.freeze({
                userId: command.userId,
                customerId,
                occurredAtMs,
                context: command.auditContext,
            });

            if (command.absoluteExpiresAtMs <= occurredAtMs) {
                throw new IamCommandDenied(
                    'resolved-session-deadline-expired',
                    this.auditEvents.customerSessionCreationDenied({
                        ...auditInput,
                        reasonCode: 'resolved-session-deadline-expired',
                    })
                );
            }

            const created = transaction.sessions.createCustomerSession({
                sessionId: command.sessionId,
                userId: command.userId,
                customerId,
                createdAtMs: occurredAtMs,
                idleTimeoutMs: command.idleTimeoutMs,
                absoluteExpiresAtMs: command.absoluteExpiresAtMs,
            });

            if (!created) {
                throw new IamCommandDenied(
                    'customer-session-creation-unavailable',
                    this.auditEvents.customerSessionCreationDenied({
                        ...auditInput,
                        reasonCode: 'customer-session-creation-unavailable',
                    })
                );
            }

            return {
                value: Object.freeze({ sessionId: command.sessionId }),
                auditEvent: this.auditEvents.customerSessionCreated(auditInput),
            };
        });
    }
}
