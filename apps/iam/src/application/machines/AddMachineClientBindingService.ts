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
import type { UuidV7Port } from '../ports/UuidV7Port';
import { isValidMachineClientIdentity } from './MachinePrincipalCommandValidation';
import {
    denialContext,
    gateRoleManagementOperator,
    operatorContext,
    readOperatorCommandOrigin,
} from '../authorization/RoleManagementSupport';

export type AddMachineClientBindingCommand = {
    readonly servicePrincipalId: string;
    /** Exact issuer and provider-verified OAuth client identifier from a trusted registration flow. */
    readonly issuer: string;
    readonly clientIdentifier: string;
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    readonly authenticatedOperator: unknown;
    /** `http` when called by an operator route (audit origin); anything else is recorded as `internal`. */
    readonly origin?: OperatorCommandOrigin;
};

/**
 * Adds one distinct client identity for a later rotation overlap, for an active platform operator with strictly
 * fresh (`PT5M`) proof re-derived inside the transaction; no OAuth secret is accepted or stored.
 */
export class AddMachineClientBindingService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly uuidV7: UuidV7Port,
        private readonly auditEvents: MachinePrincipalAuditEventFactoryPort,
        private readonly clockUncertaintyMs: number
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Provider clock uncertainty must be a non-negative safe integer.');
        }
    }

    execute(command: AddMachineClientBindingCommand) {
        const servicePrincipalId = parseServicePrincipalId(command.servicePrincipalId);
        const occurredAtMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
            throw new RangeError('Machine binding clock value is invalid.');
        }

        const origin = readOperatorCommandOrigin(command?.origin);

        return executeAuditedCommand(this.unitOfWork, transaction => {
            const gate = gateRoleManagementOperator(transaction, command?.authenticatedOperator, occurredAtMs, this.clockUncertaintyMs);
            const auditDenied = (
                reasonCode:
                    | 'actor-not-authorized'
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
                        context: denialContext(gate, origin),
                        reasonCode,
                    })
                );

            if (gate.operatorUserId === undefined) {
                throw auditDenied('actor-not-authorized');
            }

            const auditContext = operatorContext(gate.operatorUserId, origin);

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
