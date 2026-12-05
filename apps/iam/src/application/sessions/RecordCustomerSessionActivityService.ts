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
import type { SessionActivityOutcome } from '../ports/SessionRepositoryPort';

/**
 * Internal application slice for committing one customer-session activity.
 * It does not authenticate a caller or evaluate membership, RBAC, proof, or
 * resource scope; those checks must be part of the future protected-request flow.
 */
export class RecordCustomerSessionActivityService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort
    ) {}

    execute(sessionId: string): SessionActivityOutcome {
        if (sessionId.length === 0) {
            throw new TypeError('Session identifier is invalid.');
        }

        return this.unitOfWork.runInTransaction(transaction => {
            // Sample after BEGIN IMMEDIATE so the serialized transaction uses its own current time.
            const nowMs = this.clock.now() * 1_000;

            if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
                throw new RangeError('Session activity clock value is invalid.');
            }

            return transaction.sessions.recordAuthorizedActivity(sessionId, nowMs);
        });
    }
}
