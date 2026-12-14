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

import { IamCommandDenied, executeAuditedCommand } from '../commands/executeAuditedCommand';
import type { CustomerSelectionAuditContext, CustomerSelectionAuditEventFactoryPort } from '../ports/CustomerSelectionAuditEventFactoryPort';
import type { ClockPort } from '../ports/ClockPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { SelectionCredentialPort } from '../ports/SelectionCredentialPort';

export interface CancelCustomerSelectionContextCommand {
    /** Opaque ticket cookie value; never included in an error or audit event. */
    readonly ticket: string;
    /** Independent browser-binding cookie value; never included in an error or audit event. */
    readonly browserBindingToken: string;
    /** Supplied by trusted ingress/application composition, never from request data. */
    readonly auditContext: CustomerSelectionAuditContext;
}

export type CancelCustomerSelectionContextResult =
    | Readonly<{ status: 'cancelled' }>
    | Readonly<{ status: 'unavailable'; auditPersisted: boolean }>;

/** Atomically cancels a browser-bound pending context; it does not create a session or authenticate its caller. */
export class CancelCustomerSelectionContextService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly credentials: SelectionCredentialPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: CustomerSelectionAuditEventFactoryPort
    ) {}

    execute(command: CancelCustomerSelectionContextCommand): CancelCustomerSelectionContextResult {
        let ticketDigest;
        let browserBindingDigest;

        try {
            ticketDigest = this.credentials.digest(command.ticket);
            browserBindingDigest = this.credentials.digest(command.browserBindingToken);
        } catch (error) {
            if (!(error instanceof TypeError)) {
                throw error;
            }

            return this.recordUnavailable(command.auditContext);
        }

        const result = executeAuditedCommand(this.unitOfWork, transaction => {
            const occurredAtMs = this.readNowMs();
            const context = transaction.customerSelection.finishPendingContext({
                ticketDigest,
                browserBindingDigest,
                nowMs: occurredAtMs,
                outcome: 'cancelled',
            });

            if (context === undefined) {
                throw new IamCommandDenied(
                    'selection-context-unavailable',
                    this.auditEvents.contextCancellationDenied({
                        occurredAtMs,
                        context: command.auditContext,
                        reasonCode: 'selection-context-unavailable',
                    })
                );
            }

            return {
                value: undefined,
                auditEvent: this.auditEvents.contextCancelled({
                    occurredAtMs,
                    context: command.auditContext,
                    userId: context.userId,
                    contextId: context.contextId,
                }),
            };
        });

        return result.status === 'completed'
            ? Object.freeze({ status: 'cancelled' as const })
            : Object.freeze({ status: 'unavailable' as const, auditPersisted: result.auditPersisted });
    }

    private recordUnavailable(auditContext: CustomerSelectionAuditContext): CancelCustomerSelectionContextResult {
        const result = executeAuditedCommand(this.unitOfWork, () => {
            const occurredAtMs = this.readNowMs();

            throw new IamCommandDenied(
                'selection-context-unavailable',
                this.auditEvents.contextCancellationDenied({
                    occurredAtMs,
                    context: auditContext,
                    reasonCode: 'selection-context-unavailable',
                })
            );
        });

        if (result.status !== 'denied') {
            throw new Error('Selection-context denial unexpectedly completed.');
        }

        return Object.freeze({ status: 'unavailable', auditPersisted: result.auditPersisted });
    }

    private readNowMs(): number {
        const nowMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
            throw new TypeError('Customer-selection clock value is invalid.');
        }

        return nowMs;
    }
}
