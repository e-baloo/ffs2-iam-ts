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

import type { AuditEvent } from '../ports/AuditOutboxPort';
import type { IamTransactionPort } from '../ports/IamTransactionPort';
import type { SynchronousTransactionResult, UnitOfWorkPort } from '../ports/UnitOfWorkPort';

/** Expected business rejection that must be audited after the command transaction rolls back. */
export class IamCommandDenied extends Error {
    constructor(
        readonly reasonCode: string,
        readonly auditEvent: AuditEvent
    ) {
        super('IAM command was denied.');
        this.name = 'IamCommandDenied';
    }
}

export interface AuditedCommandSuccess<TValue> {
    readonly value: TValue;
    /** Omitted only for an idempotent no-op that makes no state transition. */
    readonly auditEvent?: AuditEvent;
    /** Multiple required events produced by one atomic state transition. */
    readonly auditEvents?: readonly AuditEvent[];
}

export type AuditedCommandResult<TValue> =
    | Readonly<{ status: 'completed'; value: TValue }>
    | Readonly<{ status: 'denied'; reasonCode: string; auditPersisted: boolean }>;

/**
 * Commits success evidence with a state-changing command, or records a typed
 * business denial after rollback. Idempotent no-ops may omit success evidence.
 */
export const executeAuditedCommand = <TTransaction extends IamTransactionPort, TValue>(
    unitOfWork: UnitOfWorkPort<TTransaction>,
    command: (transaction: TTransaction) => AuditedCommandSuccess<SynchronousTransactionResult<TValue>>
): AuditedCommandResult<TValue> => {
    try {
        const result = unitOfWork.runInTransaction<TValue>(transaction => {
            const success = command(transaction);

            if (success.auditEvent !== undefined && success.auditEvents !== undefined) {
                throw new TypeError('An audited command must use either auditEvent or auditEvents, not both.');
            }

            const auditEvents = success.auditEvents ?? (success.auditEvent === undefined ? [] : [success.auditEvent]);

            for (const auditEvent of auditEvents) {
                transaction.auditOutbox.append(auditEvent);
            }

            return success.value;
        });

        return Object.freeze({ status: 'completed', value: result });
    } catch (error) {
        if (!(error instanceof IamCommandDenied)) {
            throw error;
        }

        try {
            unitOfWork.runInTransaction(transaction => transaction.auditOutbox.append(error.auditEvent));
            return Object.freeze({ status: 'denied', reasonCode: error.reasonCode, auditPersisted: true });
        } catch {
            // A denial remains a denial even if durable audit storage is unavailable.
            return Object.freeze({ status: 'denied', reasonCode: error.reasonCode, auditPersisted: false });
        }
    }
};
