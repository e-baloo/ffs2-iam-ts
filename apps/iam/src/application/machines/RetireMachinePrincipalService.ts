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
import type { MachinePrincipalAuditEventFactoryPort } from '../ports/MachinePrincipalAuditEventFactoryPort';
import type { OperatorCommandOrigin } from '../authorization/RoleManagementSupport';
import { parseServicePrincipalId } from '../../domain/identifiers';
import {
    denialContext,
    gateRoleManagementOperator,
    operatorContext,
    readOperatorCommandOrigin,
} from '../authorization/RoleManagementSupport';

export type RetireMachinePrincipalCommand = {
    readonly servicePrincipalId: string;
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    readonly authenticatedOperator: unknown;
    /** `http` when called by an operator route (audit origin); anything else is recorded as `internal`. */
    readonly origin?: OperatorCommandOrigin;
};

/**
 * Retires a machine principal terminally (ADR-096), for an active platform operator with strictly fresh (`PT5M`)
 * proof re-derived inside the transaction. In one transaction the principal becomes inactive and every one of its
 * active bindings is retired, so no token can be issued or accepted for it any more: authentication, token issuance
 * and the machine authorizer already require an active principal. The audit is one `machine.principal.retired`
 * event plus one `machine.binding.retired` event per binding that the retirement closed, so the binding history
 * stays complete. Repeating the retirement is a no-op without a second audit event. It works for a principal of a
 * suspended customer too, since containing a compromised principal must not wait for the customer to be active.
 *
 * Not covered, by design: the principal's role assignments (kept as history, they decide nothing for an inactive
 * principal), tokens already issued (they stop being accepted at once because the principal is no longer active, and
 * expire within five minutes anyway), and any reactivation (a new principal must be created instead).
 */
export class RetireMachinePrincipalService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: MachinePrincipalAuditEventFactoryPort,
        private readonly clockUncertaintyMs: number
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Provider clock uncertainty must be a non-negative safe integer.');
        }
    }

    execute(command: RetireMachinePrincipalCommand) {
        const servicePrincipalId = parseServicePrincipalId(command.servicePrincipalId);
        const occurredAtMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
            throw new RangeError('Machine principal clock value is invalid.');
        }

        const origin = readOperatorCommandOrigin(command?.origin);

        return executeAuditedCommand(this.unitOfWork, transaction => {
            const gate = gateRoleManagementOperator(transaction, command?.authenticatedOperator, occurredAtMs, this.clockUncertaintyMs);
            const auditDenied = (reasonCode: 'actor-not-authorized' | 'principal-not-found') =>
                new IamCommandDenied(
                    reasonCode,
                    this.auditEvents.principalRetirementDenied({
                        occurredAtMs,
                        context: denialContext(gate, origin),
                        reasonCode,
                    })
                );

            if (gate.operatorUserId === undefined) {
                throw auditDenied('actor-not-authorized');
            }

            const auditContext = operatorContext(gate.operatorUserId, origin);
            const principal = transaction.machinePrincipals.findPrincipal(servicePrincipalId);

            if (principal === undefined) {
                throw auditDenied('principal-not-found');
            }

            if (!principal.isActive) {
                return {
                    value: Object.freeze({ servicePrincipalId, retired: false as boolean, retiredBindingCount: 0 }),
                };
            }

            const retiredBindings = transaction.machinePrincipals.listActiveBindingIds(servicePrincipalId).map(bindingId => {
                const binding = transaction.machinePrincipals.findBinding(bindingId);

                if (
                    binding === undefined ||
                    !transaction.machinePrincipals.retireBinding(
                        bindingId,
                        servicePrincipalId,
                        Math.max(occurredAtMs, binding.createdAtMs)
                    )
                ) {
                    throw new Error('Machine client binding changed during its principal retirement transaction.');
                }

                return bindingId;
            });

            if (!transaction.machinePrincipals.deactivatePrincipal(servicePrincipalId, occurredAtMs)) {
                throw new Error('Machine principal changed during its retirement transaction.');
            }

            return {
                value: Object.freeze({
                    servicePrincipalId,
                    retired: true as boolean,
                    retiredBindingCount: retiredBindings.length,
                }),
                auditEvents: [
                    this.auditEvents.principalRetired({
                        servicePrincipalId,
                        customerId: principal.customerId,
                        occurredAtMs,
                        context: auditContext,
                    }),
                    ...retiredBindings.map(bindingId =>
                        this.auditEvents.bindingRetired({
                            servicePrincipalId,
                            bindingId,
                            customerId: principal.customerId,
                            occurredAtMs,
                            context: auditContext,
                        })
                    ),
                ],
            };
        });
    }
}
