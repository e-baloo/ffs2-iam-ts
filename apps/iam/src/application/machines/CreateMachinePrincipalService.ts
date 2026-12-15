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
import { parseCustomerId, parseMachineClientBindingId, parseServicePrincipalId } from '../../domain/identifiers';
import type { UuidV7Port } from '../ports/UuidV7Port';
import { isValidMachineClientIdentity, validateMachinePrincipalAuditContext } from './MachinePrincipalCommandValidation';

export interface CreateMachinePrincipalCommand {
    readonly customerId: string;
    /** Exact issuer and provider-verified OAuth client identifier from a trusted registration flow. */
    readonly issuer: string;
    readonly clientIdentifier: string;
    readonly auditContext: MachinePrincipalAuditContext;
}

/**
 * Creates a customer-bound principal and its initial exact client binding atomically.
 * This internal service does not authenticate/authorize its caller or verify provider claims.
 */
export class CreateMachinePrincipalService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly uuidV7: UuidV7Port,
        private readonly auditEvents: MachinePrincipalAuditEventFactoryPort
    ) {}

    execute(command: CreateMachinePrincipalCommand) {
        validateMachinePrincipalAuditContext(command.auditContext);
        const customerId = parseCustomerId(command.customerId);
        const occurredAtMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
            throw new RangeError('Machine principal clock value is invalid.');
        }

        const auditContext = command.auditContext;
        const auditDenied = (reasonCode: 'customer-unavailable' | 'machine-principal-already-exists' | 'client-identity-already-bound' | 'invalid-command') =>
            new IamCommandDenied(
                reasonCode,
                this.auditEvents.principalCreationDenied({ occurredAtMs, context: auditContext, reasonCode })
            );

        return executeAuditedCommand(this.unitOfWork, transaction => {
            if (!isValidMachineClientIdentity(command.issuer, command.clientIdentifier)) {
                throw auditDenied('invalid-command');
            }

            if (transaction.memberships.findCustomerStatus(customerId) !== 'active') {
                throw auditDenied('customer-unavailable');
            }

            if (transaction.machinePrincipals.findBindingIdByClientIdentity(command.issuer, command.clientIdentifier)) {
                throw auditDenied('client-identity-already-bound');
            }

            const servicePrincipalId = parseServicePrincipalId(this.uuidV7.generate());

            if (transaction.machinePrincipals.findPrincipal(servicePrincipalId) !== undefined) {
                throw auditDenied('machine-principal-already-exists');
            }

            const bindingId = parseMachineClientBindingId(this.uuidV7.generate());
            transaction.machinePrincipals.createPrincipal(servicePrincipalId, customerId, occurredAtMs);
            transaction.machinePrincipals.createBinding({
                bindingId,
                servicePrincipalId,
                issuer: command.issuer,
                clientIdentifier: command.clientIdentifier,
                createdAtMs: occurredAtMs,
            });

            const principalAuditInput = Object.freeze({
                servicePrincipalId,
                customerId,
                occurredAtMs,
                context: auditContext,
            });
            const bindingAuditInput = Object.freeze({ ...principalAuditInput, bindingId });

            return {
                value: Object.freeze({ servicePrincipalId, bindingId }),
                auditEvents: [
                    this.auditEvents.principalCreated(principalAuditInput),
                    this.auditEvents.bindingCreated(bindingAuditInput),
                ],
            };
        });
    }
}
