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
import type { UuidV7Port } from '../ports/UuidV7Port';
import { isValidMachineClientIdentity, validateMachinePrincipalAuditContext } from './MachinePrincipalCommandValidation';

export interface AddMachineClientBindingCommand {
    readonly servicePrincipalId: string;
    /** Exact issuer and provider-verified OAuth client identifier from a trusted registration flow. */
    readonly issuer: string;
    readonly clientIdentifier: string;
    readonly auditContext: MachinePrincipalAuditContext;
}

/** Adds one distinct client identity for a later rotation overlap; no OAuth secret is accepted or stored. */
export class AddMachineClientBindingService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly uuidV7: UuidV7Port,
        private readonly auditEvents: MachinePrincipalAuditEventFactoryPort
    ) {}

    execute(command: AddMachineClientBindingCommand) {
        validateMachinePrincipalAuditContext(command.auditContext);
        const servicePrincipalId = parseServicePrincipalId(command.servicePrincipalId);
        const occurredAtMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
            throw new RangeError('Machine binding clock value is invalid.');
        }

        const auditContext = command.auditContext;
        const auditDenied = (
            reasonCode:
                | 'machine-principal-unavailable'
                | 'client-identity-already-bound'
                | 'active-binding-limit-reached'
                | 'invalid-command'
        ) =>
            new IamCommandDenied(
                reasonCode,
                this.auditEvents.bindingCreationDenied({
                    servicePrincipalId,
                    occurredAtMs,
                    context: auditContext,
                    reasonCode,
                })
            );

        return executeAuditedCommand(this.unitOfWork, transaction => {
            if (!isValidMachineClientIdentity(command.issuer, command.clientIdentifier)) {
                throw auditDenied('invalid-command');
            }

            const principal = transaction.machinePrincipals.findPrincipal(servicePrincipalId);

            if (principal === undefined || !principal.isActive || principal.customerStatus !== 'active') {
                throw auditDenied('machine-principal-unavailable');
            }

            if (transaction.machinePrincipals.findBindingIdByClientIdentity(command.issuer, command.clientIdentifier)) {
                throw auditDenied('client-identity-already-bound');
            }

            if (transaction.machinePrincipals.countActiveBindings(servicePrincipalId) >= 2) {
                throw auditDenied('active-binding-limit-reached');
            }

            const bindingId = parseMachineClientBindingId(this.uuidV7.generate());
            transaction.machinePrincipals.createBinding({
                bindingId,
                servicePrincipalId,
                issuer: command.issuer,
                clientIdentifier: command.clientIdentifier,
                createdAtMs: occurredAtMs,
            });

            return {
                value: Object.freeze({ servicePrincipalId, bindingId }),
                auditEvent: this.auditEvents.bindingCreated({
                    servicePrincipalId,
                    bindingId,
                    customerId: principal.customerId,
                    occurredAtMs,
                    context: auditContext,
                }),
            };
        });
    }
}
