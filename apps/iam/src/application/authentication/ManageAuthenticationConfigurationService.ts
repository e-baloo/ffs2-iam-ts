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
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { AuditConfigurationKind } from '../ports/AuditOutboxPort';
import type {
    AuthenticationConfigurationAuditEventFactoryPort,
    AuthenticationConfigurationDenialReason,
} from '../ports/AuthenticationConfigurationAuditEventFactoryPort';
import type { AuthenticationConfigurationState } from '../ports/AuthenticationConfigurationRepositoryPort';
import type { CustomerHumanAssuranceProfile } from '../ports/CustomerSelectionRepositoryPort';
import type { OperatorCommandOrigin } from '../authorization/RoleManagementSupport';
import { parseCustomerId, type CustomerId } from '../../domain/identifiers';
import {
    denialContext,
    gateRoleManagementOperator,
    operatorContext,
    readOperatorCommandOrigin,
} from '../authorization/RoleManagementSupport';

/** The only connection an operator can approve: the configured human-login one, with the issuer read from configuration. */
export type ConfiguredHumanLoginConnection = Readonly<{ connectionId: string; issuer: string }>;

type BaseCommand = {
    readonly customerId: string;
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    readonly authenticatedOperator: unknown;
    /** `http` when called by an operator route (audit origin); anything else is recorded as `internal`. */
    readonly origin?: OperatorCommandOrigin;
};

export type ConnectionApprovalCommand = BaseCommand & { readonly connectionId: string };
export type AssurancePolicyCommand = BaseCommand & { readonly requiredAssuranceProfile: string };

const ASSURANCE_PROFILES: ReadonlySet<string> = new Set<CustomerHumanAssuranceProfile>(['webauthn_uv_v1']);

/**
 * Operator approval of the configured OIDC connection and activation of the assurance policy for one customer
 * (ADR-087), the two facts a normal human login needs before a customer is eligible. Both need an active platform
 * operator with strictly fresh (`PT5M`) proof re-derived inside the transaction; a single operator is enough.
 * Approving or activating needs an active customer; revoking only needs the customer to exist. Repeating a command
 * that changes nothing is a no-op without audit. Revoking does not end sessions that already exist: that is a
 * separate decision, not made here.
 */
export class ManageAuthenticationConfigurationService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: AuthenticationConfigurationAuditEventFactoryPort,
        private readonly humanLoginConnection: ConfiguredHumanLoginConnection,
        private readonly clockUncertaintyMs: number
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Provider clock uncertainty must be a non-negative safe integer.');
        }
    }

    approveConnection(command: ConnectionApprovalCommand) {
        return this.changeConnection(command, 'active');
    }

    revokeConnection(command: ConnectionApprovalCommand) {
        return this.changeConnection(command, 'revoked');
    }

    activateAssurancePolicy(command: AssurancePolicyCommand) {
        return this.changePolicy(command, 'active');
    }

    revokeAssurancePolicy(command: AssurancePolicyCommand) {
        return this.changePolicy(command, 'revoked');
    }

    private changeConnection(command: ConnectionApprovalCommand, status: AuthenticationConfigurationState) {
        return this.run(command, 'oidc-connection-approval', status, (transaction, customerId, atMs) => {
            if (command.connectionId !== this.humanLoginConnection.connectionId) {
                return 'connection-not-configured';
            }

            return {
                subjectId: this.humanLoginConnection.connectionId,
                outcome: transaction.authenticationConfiguration.setConnectionApproval({
                    customerId,
                    connectionId: this.humanLoginConnection.connectionId,
                    issuer: this.humanLoginConnection.issuer,
                    status,
                    atMs,
                }),
            };
        });
    }

    private changePolicy(command: AssurancePolicyCommand, status: AuthenticationConfigurationState) {
        return this.run(command, 'human-assurance-policy', status, (transaction, customerId, atMs) => {
            if (typeof command.requiredAssuranceProfile !== 'string' || !ASSURANCE_PROFILES.has(command.requiredAssuranceProfile)) {
                return 'invalid-command';
            }

            return {
                subjectId: customerId,
                outcome: transaction.authenticationConfiguration.setAssurancePolicy({
                    customerId,
                    profile: command.requiredAssuranceProfile as CustomerHumanAssuranceProfile,
                    status,
                    atMs,
                }),
            };
        });
    }

    private run(
        command: BaseCommand,
        kind: AuditConfigurationKind,
        status: AuthenticationConfigurationState,
        apply: (
            transaction: IamTransactionPort,
            customerId: CustomerId,
            atMs: number
        ) => 'connection-not-configured' | 'invalid-command' | { subjectId: string; outcome: 'changed' | 'unchanged' }
    ) {
        const customerId = parseCustomerId(command.customerId);
        const occurredAtMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
            throw new RangeError('Authentication configuration clock value is invalid.');
        }

        const origin = readOperatorCommandOrigin(command?.origin);

        return executeAuditedCommand(this.unitOfWork, transaction => {
            const gate = gateRoleManagementOperator(
                transaction,
                command?.authenticatedOperator,
                occurredAtMs,
                this.clockUncertaintyMs
            );
            const auditDenied = (reasonCode: AuthenticationConfigurationDenialReason) =>
                new IamCommandDenied(
                    reasonCode,
                    this.auditEvents.changeDenied({ kind, occurredAtMs, context: denialContext(gate, origin), reasonCode })
                );

            if (gate.operatorUserId === undefined) {
                throw auditDenied('actor-not-authorized');
            }

            const customerStatus = transaction.memberships.findCustomerStatus(customerId);

            if (customerStatus === undefined || (status === 'active' && customerStatus !== 'active')) {
                throw auditDenied('customer-unavailable');
            }

            const applied = apply(transaction, customerId, occurredAtMs);

            if (typeof applied === 'string') {
                throw auditDenied(applied);
            }

            if (applied.outcome === 'unchanged') {
                return { value: Object.freeze({ customerId, changed: false as boolean }) };
            }

            return {
                value: Object.freeze({ customerId, changed: true as boolean }),
                auditEvent: this.auditEvents.changed({
                    kind,
                    status,
                    customerId,
                    subjectId: applied.subjectId,
                    occurredAtMs,
                    context: operatorContext(gate.operatorUserId, origin),
                }),
            };
        });
    }
}
