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
import { parseMembershipDisplayLabel } from '../../domain/memberships';

export type SetMembershipDisplayLabelCommand = {
    /** The session customer from an already authorized principal; a request can never name another one. */
    readonly customerId: string;
    readonly userId: string;
    /** The new label, or `null` to clear it. Validated here; an invalid label throws before any write or audit. */
    readonly label: string | null;
    readonly auditContext: MembershipAuditContext;
};

/**
 * Sets or clears the display label one customer gives a member (ADR-055/056). It does not authorize: the caller
 * must already hold `bc-iam:membership.write` for this customer (the route's guard). The membership is looked up
 * inside that customer only, so a User who is not its member is `membership-not-found`, audited as a denial and
 * indistinguishable from an unknown User. A change commits its audit event atomically; an identical label is a
 * no-op with no write and no event. The label value never appears in audit or outbox data.
 */
export class SetMembershipDisplayLabelService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: MembershipAuditEventFactoryPort
    ) {}

    execute(command: SetMembershipDisplayLabelCommand) {
        if (
            command.userId.length === 0 ||
            (command.label !== null && typeof command.label !== 'string') ||
            command.auditContext.origin.length === 0 ||
            (command.auditContext.actor !== undefined &&
                (command.auditContext.actor.kind.length === 0 || command.auditContext.actor.id.length === 0)) ||
            (command.auditContext.correlationId !== undefined && command.auditContext.correlationId.length === 0)
        ) {
            throw new TypeError('Membership display label command is invalid.');
        }

        const customerId = parseCustomerId(command.customerId);
        const displayLabel = command.label === null ? undefined : parseMembershipDisplayLabel(command.label);
        const occurredAtMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
            throw new RangeError('Membership display label clock value is invalid.');
        }

        const auditInput = Object.freeze({
            userId: command.userId,
            customerId,
            occurredAtMs,
            context: command.auditContext,
        });

        return executeAuditedCommand(this.unitOfWork, transaction => {
            const outcome = transaction.memberships.setCustomerMembershipDisplayLabel({
                userId: command.userId,
                customerId,
                displayLabel,
                updatedAtMs: occurredAtMs,
            });

            if (outcome === 'missing') {
                throw new IamCommandDenied(
                    'membership-not-found',
                    this.auditEvents.membershipLabelChangeDenied({ ...auditInput, reasonCode: 'membership-not-found' })
                );
            }

            return outcome === 'changed'
                ? { value: 'changed' as const, auditEvent: this.auditEvents.membershipLabelChanged(auditInput) }
                : { value: 'unchanged' as const };
        });
    }
}
