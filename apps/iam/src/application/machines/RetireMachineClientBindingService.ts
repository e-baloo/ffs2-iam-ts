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
    MachinePrincipalAuditContext,
    MachinePrincipalAuditEventFactoryPort,
} from '../ports/MachinePrincipalAuditEventFactoryPort';
import { parseMachineClientBindingId, parseServicePrincipalId } from '../../domain/identifiers';
import { validateMachinePrincipalAuditContext } from './MachinePrincipalCommandValidation';

export interface RetireMachineClientBindingCommand {
    readonly servicePrincipalId: string;
    readonly bindingId: string;
    readonly auditContext: MachinePrincipalAuditContext;
}

/** Retires one binding terminally; repeating the same retirement is a no-op without duplicate audit. */
export class RetireMachineClientBindingService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: MachinePrincipalAuditEventFactoryPort
    ) {}

    execute(command: RetireMachineClientBindingCommand) {
        validateMachinePrincipalAuditContext(command.auditContext);
        const servicePrincipalId = parseServicePrincipalId(command.servicePrincipalId);
        const bindingId = parseMachineClientBindingId(command.bindingId);
        const occurredAtMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
            throw new RangeError('Machine binding clock value is invalid.');
        }

        const auditContext = command.auditContext;
        const auditDenied = (reasonCode: 'binding-not-found' | 'invalid-command') =>
            new IamCommandDenied(
                reasonCode,
                this.auditEvents.bindingRetirementDenied({
                    servicePrincipalId,
                    occurredAtMs,
                    context: auditContext,
                    reasonCode,
                })
            );

        return executeAuditedCommand(this.unitOfWork, transaction => {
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
