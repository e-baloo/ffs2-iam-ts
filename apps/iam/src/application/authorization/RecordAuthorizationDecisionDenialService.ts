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
import type { AuditOrigin } from '../ports/AuditOutboxPort';
import type {
    AuthorizationDecisionAuditEventFactoryPort,
    AuthorizationDecisionDenialReason,
    AuthorizationDecisionPrincipal,
} from '../ports/AuthorizationDecisionAuditEventFactoryPort';
import type { AuditSamplingLoggerPort } from '../ports/AuditSamplingLoggerPort';
import type { ClockPort } from '../ports/ClockPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { CustomerId } from '../../domain/identifiers';

export type AuthorizationDecisionDenial = Readonly<{
    principal: AuthorizationDecisionPrincipal;
    customerId: CustomerId;
    permissionId: string;
    reasonCode: AuthorizationDecisionDenialReason;
}>;

/** Best-effort evidence of a policy refusal; the caller always answers the original decision. */
export type AuthorizationDecisionDenialRecorderPort = {
    record(denial: AuthorizationDecisionDenial): void;
};

type SamplerLabel = Readonly<{ reasonCode: AuthorizationDecisionDenialReason }>;

/**
 * Persists `authorization.decision_denied` for a policy refusal of an authenticated principal, at most one event per
 * (principal, customer, permission, reason) per 60 s window and process (ADR-095). The repeats are counted in the
 * operational log, not stored: the audit is a sample of refusals, not a complete ledger. The write is a separate
 * best-effort transaction after the decision; building or storing failures are swallowed so that audit availability
 * never changes the answer of the authorizer.
 */
export class RecordAuthorizationDecisionDenialService implements AuthorizationDecisionDenialRecorderPort {
    private readonly sampler: AuditEventSampler<SamplerLabel>;

    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: Pick<AuthorizationDecisionAuditEventFactoryPort, 'decisionDenied'>,
        private readonly origin: AuditOrigin,
        samplingLogger?: AuditSamplingLoggerPort
    ) {
        this.sampler = new AuditEventSampler<SamplerLabel>((label, suppressed) =>
            samplingLogger?.logSuppressed({
                action: 'authorization.decision_denied',
                reasonCode: label.reasonCode,
                suppressed,
                windowMs: AUDIT_SAMPLING_WINDOW_MS,
            })
        );
    }

    record(denial: AuthorizationDecisionDenial): void {
        let key: string | undefined;

        try {
            const occurredAtMs = this.clock.now() * 1_000;

            key = [denial.principal.kind, denial.principal.id, denial.customerId, denial.permissionId, denial.reasonCode].join(
                '\u0000'
            );

            if (!this.sampler.admit(key, { reasonCode: denial.reasonCode }, occurredAtMs)) {
                return;
            }

            const event = this.auditEvents.decisionDenied({
                occurredAtMs,
                origin: this.origin,
                principal: denial.principal,
                customerId: denial.customerId,
                permissionId: denial.permissionId,
                reasonCode: denial.reasonCode,
            });

            this.unitOfWork.runInTransaction(transaction => transaction.auditOutbox.append(event));
        } catch {
            if (key !== undefined) {
                this.sampler.release(key);
            }
        }
    }
}
