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
    CustomerLoginRefusalReason,
    CustomerSelectionAuditContext,
    CustomerSelectionAuditEventFactoryPort,
} from '../ports/CustomerSelectionAuditEventFactoryPort';

/** Best-effort evidence of a customer login refused after verified provider evidence (ADR-093). */
export type CustomerLoginRefusalRecorderPort = {
    record(reasonCode: CustomerLoginRefusalReason, context: CustomerSelectionAuditContext): void;
};

/**
 * Persists one anonymous `authentication.login_denied` event. Failures to build or store the event are swallowed:
 * audit availability must never change the generic public answer of the callback.
 */
export class RecordCustomerLoginRefusalService implements CustomerLoginRefusalRecorderPort {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: Pick<CustomerSelectionAuditEventFactoryPort, 'loginRefused'>
    ) {}

    record(reasonCode: CustomerLoginRefusalReason, context: CustomerSelectionAuditContext): void {
        try {
            const event = this.auditEvents.loginRefused({
                occurredAtMs: this.clock.now() * 1_000,
                context,
                reasonCode,
            });

            this.unitOfWork.runInTransaction(transaction => transaction.auditOutbox.append(event));
        } catch {
            // Intentionally ignored: see class documentation.
        }
    }
}
