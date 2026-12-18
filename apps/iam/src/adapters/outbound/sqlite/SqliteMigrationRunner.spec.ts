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

import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type Database from 'better-sqlite3';
import { describe, expect, it } from 'vitest';
import { SqliteUnitOfWorkAdapter } from './SqliteUnitOfWorkAdapter';
import { SqliteMigrationError, SqliteMigrationRunner, type SqliteMigrationDefinition } from './SqliteMigrationRunner';

const MIGRATION_ONE: SqliteMigrationDefinition = {
    version: 1,
    name: 'create-migration-test-records',
    sql: `
        CREATE TABLE migration_test_records (
            id TEXT PRIMARY KEY NOT NULL,
            value TEXT NOT NULL
        ) STRICT;
    `,
};

const MIGRATION_TWO: SqliteMigrationDefinition = {
    version: 2,
    name: 'add-migration-test-revision',
    sql: `
        ALTER TABLE migration_test_records
        ADD COLUMN revision INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0);
    `,
};

type AppliedMigrationRow = {
    readonly version: number;
    readonly name: string;
    readonly checksum: string;
};

describe('SQLite migration runner', () => {
    it('reopens the database, reads the applied history and resumes with a new migration', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-migrations-reopen-'));
        const filename = join(directory, 'migrations.sqlite');
        let unitOfWork = new SqliteUnitOfWorkAdapter(filename, () => undefined);

        try {
            expect(
                new SqliteMigrationRunner(unitOfWork.connectionForInfrastructure, [MIGRATION_ONE]).migrate()
            ).toEqual([1]);
            unitOfWork.close();
            unitOfWork = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            expect(
                new SqliteMigrationRunner(unitOfWork.connectionForInfrastructure, [MIGRATION_ONE, MIGRATION_TWO]).migrate()
            ).toEqual([2]);
            expect(readMigrationHistory(unitOfWork.connectionForInfrastructure).map(row => row.version)).toEqual([
                1, 2,
            ]);
        } finally {
            unitOfWork.close();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('creates an empty database, upgrades existing data, records checksums and safely reruns', () => {
        withDatabase((connection) => {
            const firstRun = new SqliteMigrationRunner(connection, [MIGRATION_ONE]);

            expect(firstRun.migrate()).toEqual([1]);
            connection.prepare('INSERT INTO migration_test_records (id, value) VALUES (?, ?)').run('legacy-1', 'kept');

            const upgraded = new SqliteMigrationRunner(connection, [MIGRATION_ONE, MIGRATION_TWO]);

            expect(upgraded.migrate()).toEqual([2]);
            expect(upgraded.migrate()).toEqual([]);
            expect(
                connection.prepare('SELECT id, value, revision FROM migration_test_records').get()
            ).toEqual({ id: 'legacy-1', value: 'kept', revision: 1 });
            expect(readMigrationHistory(connection)).toEqual([
                { version: 1, name: MIGRATION_ONE.name, checksum: checksumOf(MIGRATION_ONE.sql) },
                { version: 2, name: MIGRATION_TWO.name, checksum: checksumOf(MIGRATION_TWO.sql) },
            ]);
        });
    });

    it('rejects changed applied scripts before applying any pending migration', () => {
        withDatabase((connection) => {
            new SqliteMigrationRunner(connection, [MIGRATION_ONE]).migrate();
            connection.prepare('INSERT INTO migration_test_records (id, value) VALUES (?, ?)').run('kept', 'value');

            const changedMigrationOne = { ...MIGRATION_ONE, sql: `${MIGRATION_ONE.sql}\n-- changed` };

            expect(() =>
                new SqliteMigrationRunner(connection, [changedMigrationOne, MIGRATION_TWO]).migrate()
            ).toThrowError(expect.objectContaining({ reason: 'checksum-mismatch', version: 1 }));

            expect(readMigrationHistory(connection).map(row => row.version)).toEqual([1]);
            expect(readColumnNames(connection)).toEqual(['id', 'value']);
            expect(connection.prepare('SELECT value FROM migration_test_records WHERE id = ?').get('kept')).toEqual({
                value: 'value',
            });
        });
    });

    it('rolls back a failed migration, retains prior versions and allows corrected recovery', () => {
        withDatabase((connection) => {
            new SqliteMigrationRunner(connection, [MIGRATION_ONE]).migrate();

            const failedMigration: SqliteMigrationDefinition = {
                ...MIGRATION_TWO,
                sql: `
                    ALTER TABLE migration_test_records ADD COLUMN revision INTEGER NOT NULL DEFAULT 1;
                    CREATE TABLE migration_partial_artifact (id INTEGER PRIMARY KEY) STRICT;
                    THIS IS NOT VALID SQL;
                `,
            };

            const failure = captureThrown(() =>
                new SqliteMigrationRunner(connection, [MIGRATION_ONE, failedMigration]).migrate()
            );

            expect(failure).toBeInstanceOf(SqliteMigrationError);
            expect(failure).toMatchObject({ reason: 'migration-failed', version: 2 });
            expect((failure as Error).message).not.toContain('THIS IS NOT VALID SQL');
            expect(failure).not.toHaveProperty('cause');
            expect(readMigrationHistory(connection).map(row => row.version)).toEqual([1]);
            expect(readColumnNames(connection)).toEqual(['id', 'value']);
            expect(
                connection
                    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?")
                    .get('migration_partial_artifact')
            ).toBeUndefined();

            expect(new SqliteMigrationRunner(connection, [MIGRATION_ONE, MIGRATION_TWO]).migrate()).toEqual([2]);
            expect(readMigrationHistory(connection).map(row => row.version)).toEqual([1, 2]);
        });
    });

    it('rejects databases migrated by a newer binary or with a history gap', () => {
        withDatabase((connection) => {
            new SqliteMigrationRunner(connection, [MIGRATION_ONE, MIGRATION_TWO]).migrate();

            expect(() => new SqliteMigrationRunner(connection, [MIGRATION_ONE]).migrate()).toThrowError(
                expect.objectContaining({ reason: 'unknown-applied-version', version: 2 })
            );

            connection.prepare('DELETE FROM iam_schema_migrations WHERE version = 1').run();

            expect(() => new SqliteMigrationRunner(connection, [MIGRATION_ONE, MIGRATION_TWO]).migrate()).toThrowError(
                expect.objectContaining({ reason: 'history-gap', version: 2 })
            );
        });
    });

    it('checks without writing that every migration is applied, for processes that must not migrate', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-migrations-current-'));
        const unitOfWork = new SqliteUnitOfWorkAdapter(join(directory, 'migrations.sqlite'), () => undefined);

        try {
            const connection = unitOfWork.connectionForInfrastructure;
            const reason = (migrations: readonly SqliteMigrationDefinition[]): unknown => {
                try {
                    new SqliteMigrationRunner(connection, migrations).assertCurrent();
                } catch (error) {
                    return error instanceof SqliteMigrationError ? [error.reason, error.version] : error;
                }

                return 'current';
            };

            // Never migrated: outdated, and the check created no history.
            expect(reason([MIGRATION_ONE])).toEqual(['schema-outdated', 1]);
            expect(connection.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name = 'iam_schema_migrations'").get()).toEqual({ n: 0 });

            new SqliteMigrationRunner(connection, [MIGRATION_ONE]).migrate();
            expect(reason([MIGRATION_ONE])).toBe('current');

            // A binary with a newer migration than the database refuses; an older binary refuses too.
            expect(reason([MIGRATION_ONE, MIGRATION_TWO])).toEqual(['schema-outdated', 2]);
            new SqliteMigrationRunner(connection, [MIGRATION_ONE, MIGRATION_TWO]).migrate();
            expect(reason([MIGRATION_ONE])).toEqual(['unknown-applied-version', 2]);
            expect(reason([MIGRATION_ONE, { ...MIGRATION_TWO, sql: `${MIGRATION_TWO.sql} ` }])).toEqual(['checksum-mismatch', 2]);
        } finally {
            unitOfWork.close();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('rejects non-ordered, duplicate, empty, or invalid migration definitions', () => {
        withDatabase((connection) => {
            expect(
                () => new SqliteMigrationRunner(connection, [MIGRATION_TWO, MIGRATION_ONE])
            ).toThrowError(expect.objectContaining({ reason: 'invalid-migration-set' }));
            expect(
                () => new SqliteMigrationRunner(connection, [MIGRATION_ONE, { ...MIGRATION_TWO, version: 1 }])
            ).toThrowError(expect.objectContaining({ reason: 'invalid-migration-set' }));
            expect(
                () => new SqliteMigrationRunner(connection, [{ ...MIGRATION_ONE, name: ' ' }])
            ).toThrowError(expect.objectContaining({ reason: 'invalid-migration-set' }));
        });
    });
});

const withDatabase = (test: (connection: Database.Database) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-migrations-'));
    const unitOfWork = new SqliteUnitOfWorkAdapter(join(directory, 'migrations.sqlite'), () => undefined);

    try {
        test(unitOfWork.connectionForInfrastructure);
    } finally {
        unitOfWork.close();
        rmSync(directory, { recursive: true, force: true });
    }
};

const readMigrationHistory = (connection: Database.Database): readonly AppliedMigrationRow[] =>
    connection
        .prepare('SELECT version, name, checksum FROM iam_schema_migrations ORDER BY version ASC')
        .all() as AppliedMigrationRow[];

const readColumnNames = (connection: Database.Database): readonly string[] =>
    (connection.prepare('PRAGMA table_info(migration_test_records)').all() as { readonly name: string }[]).map(
        column => column.name
    );

const checksumOf = (sql: string): string => createHash('sha256').update(sql, 'utf8').digest('hex');

const captureThrown = (operation: () => unknown): unknown => {
    try {
        operation();
    } catch (error) {
        return error;
    }

    throw new Error('Expected operation to throw.');
};
