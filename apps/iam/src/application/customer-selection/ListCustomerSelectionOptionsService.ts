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

import type { CustomerSelectionAuditContext, CustomerSelectionAuditEventFactoryPort } from '../ports/CustomerSelectionAuditEventFactoryPort';
import type { CustomerSelectionOption } from '../ports/CustomerSelectionRepositoryPort';
import type { ClockPort } from '../ports/ClockPort';
import type { NumberedPage, NumberedPageRequest } from '../ports/OrganizationDirectoryPort';
import type { SelectionCredentialPort } from '../ports/SelectionCredentialPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import { IamCommandDenied, executeAuditedCommand } from '../commands/executeAuditedCommand';
import { isAuthenticationProofFreshAt } from '../authentication/AuthenticationProof';

export interface ListCustomerSelectionOptionsCommand extends NumberedPageRequest {
    /** Opaque ticket cookie value; never included in an error or audit event. */
    readonly ticket: string;
    /** Independent browser-binding cookie value; never included in an error or audit event. */
    readonly browserBindingToken: string;
    /** Supplied by trusted ingress/application composition, never from request data. */
    readonly auditContext: CustomerSelectionAuditContext;
}

export type ListCustomerSelectionOptionsResult =
    | Readonly<{ status: 'listed'; page: NumberedPage<CustomerSelectionOption> }>
    | Readonly<{ status: 'unavailable'; auditPersisted: boolean }>;

/** Lists only the current context's eligible customers; it never creates or consumes a context/session. */
export class ListCustomerSelectionOptionsService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly credentials: SelectionCredentialPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: CustomerSelectionAuditEventFactoryPort,
        private readonly clockUncertaintyMs: number
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Provider clock uncertainty must be a non-negative safe integer.');
        }
    }

    execute(command: ListCustomerSelectionOptionsCommand): ListCustomerSelectionOptionsResult {
        const pageRequest = normalizePageRequest(command);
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
            const nowMs = this.readNowMs();
            const context = transaction.customerSelection.findPendingContext({
                ticketDigest,
                browserBindingDigest,
                nowMs,
            });

            if (context === undefined) {
                throw new IamCommandDenied(
                    'selection-context-unavailable',
                    this.auditEvents.listDenied({
                        occurredAtMs: nowMs,
                        context: command.auditContext,
                        reasonCode: 'selection-context-unavailable',
                    })
                );
            }

            if (
                !isAuthenticationProofFreshAt(context.authenticationEvidence.proof, nowMs, {
                    clockUncertaintyMs: this.clockUncertaintyMs,
                    timestampPrecisionMs: context.authenticationEvidence.timestampPrecisionMs,
                })
            ) {
                throw new IamCommandDenied(
                    'selection-context-unavailable',
                    this.auditEvents.listDenied({
                        occurredAtMs: nowMs,
                        context: command.auditContext,
                        reasonCode: 'selection-context-unavailable',
                    })
                );
            }

            return {
                value: transaction.customerSelection.listEligibleCustomers({
                    userId: context.userId,
                    issuer: context.issuer,
                    subject: context.subject,
                    connectionId: context.connectionId,
                    assuranceProfile: 'webauthn_uv_v1',
                    page: pageRequest.page,
                    pageSize: pageRequest.page_size,
                }),
            };
        });

        return result.status === 'completed'
            ? Object.freeze({ status: 'listed' as const, page: result.value })
            : Object.freeze({ status: 'unavailable' as const, auditPersisted: result.auditPersisted });
    }

    private recordUnavailable(auditContext: CustomerSelectionAuditContext): ListCustomerSelectionOptionsResult {
        const result = executeAuditedCommand(this.unitOfWork, () => {
            const occurredAtMs = this.readNowMs();

            throw new IamCommandDenied(
                'selection-context-unavailable',
                this.auditEvents.listDenied({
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

const normalizePageRequest = (command: NumberedPageRequest): Required<NumberedPageRequest> => {
    const page = command.page ?? 1;
    const page_size = command.page_size ?? 25;
    const offset = (page - 1) * page_size;
    const endOffset = offset + page_size;

    if (
        !Number.isSafeInteger(page) ||
        page < 1 ||
        !Number.isSafeInteger(page_size) ||
        page_size < 10 ||
        page_size > 100 ||
        !Number.isSafeInteger(offset) ||
        !Number.isSafeInteger(endOffset)
    ) {
        throw new TypeError('Customer-selection page request is invalid.');
    }

    return Object.freeze({ page, page_size });
};
