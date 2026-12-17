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
import { parseMachineClientBindingId, parseServicePrincipalId } from '../../domain/identifiers';
import {
    denialContext,
    gateRoleManagementOperator,
    operatorContext,
    readOperatorCommandOrigin,
} from '../authorization/RoleManagementSupport';

export type RetireMachineClientBindingCommand = {
    readonly servicePrincipalId: string;
    readonly bindingId: string;
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    readonly authenticatedOperator: unknown;
    /** `http` when called by an operator route (audit origin); anything else is recorded as `internal`. */
    readonly origin?: OperatorCommandOrigin;
};

/**
 * Retires one binding terminally, for an active platform operator with strictly fresh (`PT5M`) proof re-derived
 * inside the transaction; repeating the same retirement is a no-op without duplicate audit.
 */
export class RetireMachineClientBindingService {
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

    execute(command: RetireMachineClientBindingCommand) {
        const servicePrincipalId = parseServicePrincipalId(command.servicePrincipalId);
        const bindingId = parseMachineClientBindingId(command.bindingId);
        const occurredAtMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
            throw new RangeError('Machine binding clock value is invalid.');
        }

        const origin = readOperatorCommandOrigin(command?.origin);

        return executeAuditedCommand(this.unitOfWork, transaction => {
            const gate = gateRoleManagementOperator(transaction, command?.authenticatedOperator, occurredAtMs, this.clockUncertaintyMs);
            const auditDenied = (reasonCode: 'actor-not-authorized' | 'binding-not-found' | 'invalid-command') =>
                new IamCommandDenied(
                    reasonCode,
                    this.auditEvents.bindingRetirementDenied({
                        servicePrincipalId,
                        occurredAtMs,
                        context: denialContext(gate, origin),
                        reasonCode,
                    })
                );

            if (gate.operatorUserId === undefined) {
                throw auditDenied('actor-not-authorized');
            }

            const auditContext = operatorContext(gate.operatorUserId, origin);

            const binding = transaction.machinePrincipals.findBinding(bindingId);

            if (binding === undefined || binding.servicePrincipalId !== servicePrincipalId) {
                throw auditDenied('binding-not-found');
            }

            if (binding.retiredAtMs !== undefined) {
                return {
                    value: Object.freeze({ servicePrincipalId, bindingId, retired: false as boolean }),
                };
            }

            const retiredAtMs = Math.max(occurredAtMs, binding.createdAtMs);

            if (!transaction.machinePrincipals.retireBinding(bindingId, servicePrincipalId, retiredAtMs)) {
                throw new Error('Machine client binding changed during its retirement transaction.');
            }

            return {
                value: Object.freeze({ servicePrincipalId, bindingId, retired: true as boolean }),
                auditEvent: this.auditEvents.bindingRetired({
                    servicePrincipalId,
                    bindingId,
                    customerId: binding.customerId,
                    occurredAtMs,
                    context: auditContext,
                }),
            };
        });
    }
}
