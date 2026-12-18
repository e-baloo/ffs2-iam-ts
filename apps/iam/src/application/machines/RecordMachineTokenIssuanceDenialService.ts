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


import type { ClockPort } from '../ports/ClockPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type {
    MachinePrincipalAuditEventFactoryPort,
    MachineTokenIssuanceDenialReason,
} from '../ports/MachinePrincipalAuditEventFactoryPort';
import type { CustomerId, ServicePrincipalId } from '../../domain/identifiers';

/** Best-effort evidence of a refused machine token request; the caller always answers the original refusal. */
export type MachineTokenIssuanceDenialRecorderPort = {
    record(
        reasonCode: MachineTokenIssuanceDenialReason,
        principal?: Readonly<{ servicePrincipalId: ServicePrincipalId; customerId: CustomerId }>
    ): void;
};

/**
 * Persists one `machine.token.issuance_denied` event per refusal. Failures to
 * build or store the event are swallowed: audit availability must never change
 * the public OAuth answer (ADR-091).
 */
export class RecordMachineTokenIssuanceDenialService implements MachineTokenIssuanceDenialRecorderPort {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: Pick<MachinePrincipalAuditEventFactoryPort, 'tokenIssuanceDenied'>
    ) {}

    record(
        reasonCode: MachineTokenIssuanceDenialReason,
        principal?: Readonly<{ servicePrincipalId: ServicePrincipalId; customerId: CustomerId }>
    ): void {
        try {
            const event = this.auditEvents.tokenIssuanceDenied({
                occurredAtMs: this.clock.now() * 1_000,
                reasonCode,
                ...(principal === undefined ? {} : { principal }),
            });

            this.unitOfWork.runInTransaction(transaction => transaction.auditOutbox.append(event));
        } catch {
            // Intentionally ignored: see class documentation.
        }
    }
}
