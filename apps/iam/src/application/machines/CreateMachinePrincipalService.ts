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
import { parseCustomerId, parseMachineClientBindingId, parseServicePrincipalId } from '../../domain/identifiers';
import type { UuidV7Port } from '../ports/UuidV7Port';
import { isValidMachineClientIdentity } from './MachinePrincipalCommandValidation';
import {
    denialContext,
    gateRoleManagementOperator,
    operatorContext,
    readOperatorCommandOrigin,
} from '../authorization/RoleManagementSupport';

export type CreateMachinePrincipalCommand = {
    readonly customerId: string;
    /** Exact issuer and provider-verified OAuth client identifier from a trusted registration flow. */
    readonly issuer: string;
    readonly clientIdentifier: string;
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    readonly authenticatedOperator: unknown;
    /** `http` when called by an operator route (audit origin); anything else is recorded as `internal`. */
    readonly origin?: OperatorCommandOrigin;
};

/**
 * Creates a customer-bound principal and its initial exact client binding atomically, for an active platform
 * operator with strictly fresh (`PT5M`) proof re-derived inside the transaction. It does not verify provider claims.
 */
export class CreateMachinePrincipalService {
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

    execute(command: CreateMachinePrincipalCommand) {
        const customerId = parseCustomerId(command.customerId);
        const occurredAtMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
            throw new RangeError('Machine principal clock value is invalid.');
        }

        const origin = readOperatorCommandOrigin(command?.origin);

        return executeAuditedCommand(this.unitOfWork, transaction => {
            const gate = gateRoleManagementOperator(transaction, command?.authenticatedOperator, occurredAtMs, this.clockUncertaintyMs);
            const auditDenied = (
                reasonCode:
                    | 'actor-not-authorized'
                    | 'customer-unavailable'
                    | 'machine-principal-already-exists'
                    | 'client-identity-already-bound'
                    | 'invalid-command'
            ) =>
                new IamCommandDenied(
                    reasonCode,
                    this.auditEvents.principalCreationDenied({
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
