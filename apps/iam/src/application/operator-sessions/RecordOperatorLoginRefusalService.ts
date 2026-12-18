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

import type { LoginRefusalRecorderPort } from '../authentication/CompleteKeycloakHumanLoginCallbackService';
import type { ClockPort } from '../ports/ClockPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { OperatorSessionAuditEventFactoryPort } from '../ports/OperatorSessionAuditEventFactoryPort';

/**
 * Persists one anonymous, platform-scoped `session.operator.creation_denied` event for an operator login refused
 * after verified provider evidence, before any User is resolved (ADR-094). Failures are swallowed: audit
 * availability must never change the generic answer of the callback.
 */
export class RecordOperatorLoginRefusalService implements LoginRefusalRecorderPort {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: Pick<OperatorSessionAuditEventFactoryPort, 'operatorSessionCreationDenied'>
    ) {}

    record(
        reasonCode: 'identity-unavailable' | 'authentication-proof-stale',
        context: Parameters<LoginRefusalRecorderPort['record']>[1]
    ): void {
        try {
            const event = this.auditEvents.operatorSessionCreationDenied({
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
