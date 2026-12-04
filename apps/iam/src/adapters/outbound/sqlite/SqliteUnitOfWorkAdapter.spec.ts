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

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type Database from 'better-sqlite3';
import { describe, expect, it } from 'vitest';
import type { UnitOfWorkPort } from '../../../application/ports/UnitOfWorkPort';
import {
    AsyncSqliteTransactionError,
    SqliteUnitOfWorkAdapter,
} from './SqliteUnitOfWorkAdapter';

const PROOF_SCHEMA = `
    CREATE TABLE business_changes (
        id TEXT PRIMARY KEY NOT NULL,
        value TEXT NOT NULL
    ) STRICT;

    CREATE TABLE audit_events (
        event_id TEXT PRIMARY KEY NOT NULL,
        action TEXT NOT NULL,
        correlation_id TEXT NOT NULL
    ) STRICT;

    CREATE TABLE outbox_events (
        event_id TEXT PRIMARY KEY NOT NULL REFERENCES audit_events(event_id),
        subject TEXT NOT NULL,
        payload TEXT NOT NULL,
        published_at TEXT
    ) STRICT;

    CREATE TRIGGER reject_test_outbox_payload
    BEFORE INSERT ON outbox_events
    WHEN NEW.payload = 'force-failure'
    BEGIN
        SELECT RAISE(ABORT, 'forced outbox failure for transaction test');
    END;
`;

interface TransactionProofContext {
    insertBusinessChange(id: string, value: string): void;
    appendAuditEvent(eventId: string, action: string, correlationId: string): void;
    appendOutboxEvent(eventId: string, subject: string, payload: string): void;
}

interface TransactionCounts {
    readonly businessChanges: number;
    readonly auditEvents: number;
    readonly outboxEvents: number;
}

describe('SQLite unit-of-work transaction proof', () => {
    it('configures each persistent connection with foreign keys, WAL, FULL sync and bounded busy timeout', () => {
        withDatabase((unitOfWork) => {
            const connection = unitOfWork.connectionForInfrastructure;

            expect(connection.pragma('foreign_keys', { simple: true })).toBe(1);
            expect(connection.pragma('journal_mode', { simple: true })).toBe('wal');
            expect(connection.pragma('synchronous', { simple: true })).toBe(2);
            expect(connection.pragma('busy_timeout', { simple: true })).toBe(5_000);
        });
    });

    it('commits business, audit and outbox writes from the same transaction facade', () => {
        withDatabase((unitOfWork) => {
            unitOfWork.runInTransaction((transaction) => {
                transaction.insertBusinessChange('business-1', 'created');
                transaction.appendAuditEvent('event-1', 'record.created', 'correlation-1');
                transaction.appendOutboxEvent('event-1', 'iam.audit', '{"eventId":"event-1"}');
            });

            expect(readCounts(unitOfWork.connectionForInfrastructure)).toEqual({
                businessChanges: 1,
                auditEvents: 1,
                outboxEvents: 1,
            });
        });
    });

    it('rolls back all command writes, then persists a deny in a fresh transaction across reopen', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-sqlite-'));
        const filename = join(directory, 'transaction-proof.sqlite');
        let unitOfWork = openProofDatabase(filename, true);

        try {
            expect(() =>
                unitOfWork.runInTransaction((transaction) => {
                    transaction.insertBusinessChange('business-2', 'must-roll-back');
                    transaction.appendAuditEvent('event-failed', 'record.create.attempted', 'correlation-2');
                    transaction.appendOutboxEvent('event-failed', 'iam.audit', 'force-failure');
                })
            ).toThrow();

            expect(readCounts(unitOfWork.connectionForInfrastructure)).toEqual({
                businessChanges: 0,
                auditEvents: 0,
                outboxEvents: 0,
            });

            unitOfWork.runInTransaction((transaction) => {
                transaction.appendAuditEvent('event-denied', 'record.create.denied', 'correlation-2');
                transaction.appendOutboxEvent('event-denied', 'iam.audit', '{"reason":"command-failed"}');
            });

            unitOfWork.close();
            unitOfWork = openProofDatabase(filename, false);

            expect(readCounts(unitOfWork.connectionForInfrastructure)).toEqual({
                businessChanges: 0,
                auditEvents: 1,
                outboxEvents: 1,
            });
            expect(
                unitOfWork.connectionForInfrastructure
                    .prepare('SELECT action, correlation_id FROM audit_events')
                    .get()
            ).toEqual({ action: 'record.create.denied', correlation_id: 'correlation-2' });
        } finally {
            unitOfWork.close();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('enforces the audit foreign key for outbox rows', () => {
        withDatabase((unitOfWork) => {
            expect(() =>
                unitOfWork.runInTransaction((transaction) => {
                    transaction.appendOutboxEvent('missing-audit', 'iam.audit', '{}');
                })
            ).toThrow();

            expect(readCounts(unitOfWork.connectionForInfrastructure)).toEqual({
                businessChanges: 0,
                auditEvents: 0,
                outboxEvents: 0,
            });
        });
    });

    it('rejects asynchronous callbacks at the application port type boundary', () => {
        withDatabase((unitOfWork) => {
            const port: UnitOfWorkPort<TransactionProofContext> = unitOfWork;

            if (false) {
                // @ts-expect-error SQLite transaction callbacks cannot return a Promise.
                port.runInTransaction(async (transaction) => {
                    transaction.insertBusinessChange('async-write', 'forbidden');
                });
            }

            expect(typeof port.runInTransaction).toBe('function');
        });
    });

    it('rolls back and closes the connection if JavaScript bypasses the sync callback type', async () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-sqlite-'));
        const filename = join(directory, 'async-transaction-proof.sqlite');
        let unitOfWork = openProofDatabase(filename, true);
        const unsafeRun = unitOfWork.runInTransaction.bind(unitOfWork) as (
            operation: (transaction: TransactionProofContext) => Promise<void>
        ) => void;

        try {
            expect(() =>
                unsafeRun(async (transaction) => {
                    transaction.insertBusinessChange('async-write', 'must-roll-back');
                    await Promise.resolve();
                    transaction.insertBusinessChange('late-write', 'must-not-autocommit');
                })
            ).toThrow(AsyncSqliteTransactionError);

            await Promise.resolve();

            expect(() => unitOfWork.connectionForInfrastructure).toThrow('SQLite connection is closed.');
            unitOfWork = openProofDatabase(filename, false);
            expect(readCounts(unitOfWork.connectionForInfrastructure)).toEqual({
                businessChanges: 0,
                auditEvents: 0,
                outboxEvents: 0,
            });
        } finally {
            unitOfWork.close();
            rmSync(directory, { recursive: true, force: true });
        }
    });
});

const withDatabase = (test: (unitOfWork: SqliteUnitOfWorkAdapter<TransactionProofContext>) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-sqlite-'));
    const filename = join(directory, 'transaction-proof.sqlite');
    const unitOfWork = openProofDatabase(filename, true);

    try {
        test(unitOfWork);
    } finally {
        unitOfWork.close();
        rmSync(directory, { recursive: true, force: true });
    }
};

const openProofDatabase = (
    filename: string,
    createSchema: boolean
): SqliteUnitOfWorkAdapter<TransactionProofContext> => {
    const unitOfWork = new SqliteUnitOfWorkAdapter(filename, createTransactionProofContext);

    if (createSchema) {
        unitOfWork.connectionForInfrastructure.exec(PROOF_SCHEMA);
    }

    return unitOfWork;
};

const createTransactionProofContext = (connection: Database.Database): TransactionProofContext => {
    const insertBusinessChange = connection.prepare('INSERT INTO business_changes (id, value) VALUES (?, ?)');
    const appendAuditEvent = connection.prepare(
        'INSERT INTO audit_events (event_id, action, correlation_id) VALUES (?, ?, ?)'
    );
    const appendOutboxEvent = connection.prepare(
        'INSERT INTO outbox_events (event_id, subject, payload) VALUES (?, ?, ?)'
    );

    return Object.freeze({
        insertBusinessChange: (id: string, value: string): void => {
            insertBusinessChange.run(id, value);
        },
        appendAuditEvent: (eventId: string, action: string, correlationId: string): void => {
            appendAuditEvent.run(eventId, action, correlationId);
        },
        appendOutboxEvent: (eventId: string, subject: string, payload: string): void => {
            appendOutboxEvent.run(eventId, subject, payload);
        },
    });
};

const readCounts = (connection: Database.Database): TransactionCounts =>
    connection.prepare(
        `SELECT
            (SELECT COUNT(*) FROM business_changes) AS businessChanges,
            (SELECT COUNT(*) FROM audit_events) AS auditEvents,
            (SELECT COUNT(*) FROM outbox_events) AS outboxEvents`
    ).get() as TransactionCounts;
