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

import { AUDIT_SAMPLING_WINDOW_MS, AuditEventSampler } from '../audit/AuditEventSampler';
import type { AuditSamplingLoggerPort } from '../ports/AuditSamplingLoggerPort';
import type { ClockPort } from '../ports/ClockPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { MachinePrincipalAuditEventFactoryPort } from '../ports/MachinePrincipalAuditEventFactoryPort';
import type { CustomerId, ServicePrincipalId } from '../../domain/identifiers';

/** Best-effort sampled evidence of an issued machine token; the caller always answers the issuance. */
export type MachineTokenIssuanceRecorderPort = {
    record(principal: Readonly<{ servicePrincipalId: ServicePrincipalId; customerId: CustomerId }>): void;
};

/**
 * Persists `machine.token.issued` with the principal and its customer only, at most one event per principal per 60 s
 * window and process (ADR-095): a sampled record of who received tokens, not a one-row-per-token ledger. The
 * resource, the scopes, the token and its `jti` are never recorded. The repeats are counted in the operational log.
 * Failures to build or store the event are swallowed: audit availability must never change the OAuth answer.
 */
export class RecordMachineTokenIssuanceService implements MachineTokenIssuanceRecorderPort {
    private readonly sampler: AuditEventSampler<null>;

    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: Pick<MachinePrincipalAuditEventFactoryPort, 'tokenIssued'>,
        samplingLogger?: AuditSamplingLoggerPort
    ) {
        this.sampler = new AuditEventSampler<null>((_label, suppressed) =>
            samplingLogger?.logSuppressed({
                action: 'machine.token.issued',
                reasonCode: 'completed',
                suppressed,
                windowMs: AUDIT_SAMPLING_WINDOW_MS,
            })
        );
    }

    record(principal: Readonly<{ servicePrincipalId: ServicePrincipalId; customerId: CustomerId }>): void {
        let key: string | undefined;

        try {
            const occurredAtMs = this.clock.now() * 1_000;

            key = `${principal.customerId}\u0000${principal.servicePrincipalId}`;

            if (!this.sampler.admit(key, null, occurredAtMs)) {
                return;
            }

            const event = this.auditEvents.tokenIssued({ occurredAtMs, principal });

            this.unitOfWork.runInTransaction(transaction => transaction.auditOutbox.append(event));
        } catch {
            if (key !== undefined) {
                this.sampler.release(key);
            }
        }
    }
}
