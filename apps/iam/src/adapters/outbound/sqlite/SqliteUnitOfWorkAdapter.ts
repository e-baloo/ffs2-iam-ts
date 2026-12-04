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

import Database from 'better-sqlite3';
import type { UnitOfWorkPort, SynchronousTransactionResult } from '../../../application/ports/UnitOfWorkPort';

const SQLITE_BUSY_TIMEOUT_MS = 5_000;

/** Safe configuration failure without exposing a filesystem path or SQL text. */
export class SqliteDatabaseConfigurationError extends Error {
    constructor(cause?: unknown) {
        super('SQLite connection could not be configured with the required durability settings.', { cause });
        this.name = 'SqliteDatabaseConfigurationError';
    }
}

/** Indicates an invalid async callback; the connection is closed to prevent post-rollback writes. */
export class AsyncSqliteTransactionError extends Error {
    constructor() {
        super('SQLite write transaction callbacks must complete synchronously.');
        this.name = 'AsyncSqliteTransactionError';
    }
}

/** Infrastructure-only context factory; driver types stay outside application ports. */
export type SqliteTransactionContextFactory<TTransaction> = (connection: Database.Database) => TTransaction;

/**
 * Opens a persistent SQLite connection with required per-connection settings and
 * runs short `BEGIN IMMEDIATE` transactions over one transaction-scoped facade.
 */
export class SqliteUnitOfWorkAdapter<TTransaction> implements UnitOfWorkPort<TTransaction> {
    private readonly connection: Database.Database;
    private closed = false;

    constructor(
        filename: string,
        private readonly createTransactionContext: SqliteTransactionContextFactory<TTransaction>
    ) {
        const connection = new Database(filename);

        try {
            connection.pragma('foreign_keys = ON');
            connection.pragma('journal_mode = WAL');
            connection.pragma('synchronous = FULL');
            connection.pragma(`busy_timeout = ${SQLITE_BUSY_TIMEOUT_MS}`);

            const foreignKeysEnabled = connection.pragma('foreign_keys', { simple: true }) === 1;
            const journalModeIsWal = connection.pragma('journal_mode', { simple: true }) === 'wal';
            const synchronousIsFull = connection.pragma('synchronous', { simple: true }) === 2;
            const busyTimeoutIsBounded =
                connection.pragma('busy_timeout', { simple: true }) === SQLITE_BUSY_TIMEOUT_MS;

            if (!foreignKeysEnabled || !journalModeIsWal || !synchronousIsFull || !busyTimeoutIsBounded) {
                throw new SqliteDatabaseConfigurationError();
            }
        } catch (error) {
            connection.close();

            if (error instanceof SqliteDatabaseConfigurationError) {
                throw error;
            }

            throw new SqliteDatabaseConfigurationError(error);
        }

        this.connection = connection;
    }

    /** Driver access is restricted to outbound adapters and conformance tests. */
    get connectionForInfrastructure(): Database.Database {
        this.assertOpen();
        return this.connection;
    }

    /** Runs synchronously so business, audit, and outbox repositories share one commit. */
    runInTransaction<T>(
        operation: (transaction: TTransaction) => SynchronousTransactionResult<T>
    ): T {
        this.assertOpen();

        const transaction = this.connection.transaction(() => {
            const result = operation(this.createTransactionContext(this.connection)) as T;

            if (isPromiseLike(result)) {
                void Promise.resolve(result).catch(() => undefined);
                throw new AsyncSqliteTransactionError();
            }

            return result;
        });

        try {
            return transaction.immediate();
        } catch (error) {
            if (error instanceof AsyncSqliteTransactionError) {
                this.close();
            }

            throw error;
        }
    }

    /** Closes the connection once; it is safe to call during shutdown more than once. */
    close(): void {
        if (this.closed) {
            return;
        }

        this.connection.close();
        this.closed = true;
    }

    private assertOpen(): void {
        if (this.closed) {
            throw new Error('SQLite connection is closed.');
        }
    }
}

const isPromiseLike = (value: unknown): value is PromiseLike<unknown> => {
    if ((typeof value !== 'object' && typeof value !== 'function') || value === null) {
        return false;
    }

    return typeof (value as { readonly then?: unknown }).then === 'function';
};
