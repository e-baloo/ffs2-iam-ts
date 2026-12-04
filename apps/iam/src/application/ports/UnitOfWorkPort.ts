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

/** Synchronous result type; SQLite transactions must not cross an `await`. */
export type SynchronousTransactionResult<T> = T extends PromiseLike<unknown> ? never : T;

/** Runs a short transaction with one transaction-scoped repository facade. */
export interface UnitOfWorkPort<TTransaction> {
    runInTransaction<T>(operation: (transaction: TTransaction) => SynchronousTransactionResult<T>): T;
}
