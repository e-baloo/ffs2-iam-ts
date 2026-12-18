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
import type Database from 'better-sqlite3';

const MIGRATION_HISTORY_SCHEMA = `
    CREATE TABLE IF NOT EXISTS iam_schema_migrations (
        version INTEGER PRIMARY KEY NOT NULL CHECK (version > 0),
        name TEXT NOT NULL UNIQUE CHECK (length(name) > 0),
        checksum TEXT NOT NULL CHECK (
            length(checksum) = 64 AND checksum NOT GLOB '*[^0-9a-f]*'
        ),
        applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    ) STRICT;
`;

/** One ordered SQLite SQL migration, named by stable version and description. */
export type SqliteMigrationDefinition = {
    readonly version: number;
    readonly name: string;
    readonly sql: string;
};

/** Typed safe failure reasons for migration history and script application. */
export type SqliteMigrationErrorReason =
    | 'invalid-migration-set'
    | 'invalid-history'
    | 'unknown-applied-version'
    | 'history-gap'
    | 'checksum-mismatch'
    | 'migration-failed'
    | 'schema-outdated'
    | 'database-error';

/** Safe startup failure that identifies the migration version but not SQL or paths. */
export class SqliteMigrationError extends Error {
    readonly reason: SqliteMigrationErrorReason;
    readonly version: number | undefined;

    constructor(reason: SqliteMigrationErrorReason, version?: number) {
        super(
            version === undefined
                ? `SQLite migrations failed (${reason}).`
                : `SQLite migration ${version} failed (${reason}).`
        );
        this.name = 'SqliteMigrationError';
        this.reason = reason;
        this.version = version;
    }
}

type PreparedMigration = SqliteMigrationDefinition & {
    readonly checksum: string;
};

type AppliedMigration = {
    readonly version: number;
    readonly name: string;
    readonly checksum: string;
};

/**
 * Applies ordered SQLite SQL scripts and records each version/checksum in the
 * same immediate transaction as its DDL. It never repairs or downgrades a schema.
 */
export class SqliteMigrationRunner {
    private readonly migrations: readonly PreparedMigration[];

    constructor(
        private readonly connection: Database.Database,
        migrations: readonly SqliteMigrationDefinition[]
    ) {
        this.migrations = prepareMigrations(migrations);
    }

    /** Creates migration history if absent, validates it, and applies pending scripts atomically. */
    migrate(): readonly number[] {
        const transaction = this.connection.transaction(() => {
            this.connection.exec(MIGRATION_HISTORY_SCHEMA);
            const applied = this.readAppliedMigrations();
            const pending = this.validateHistory(applied);
            const insertApplied = this.connection.prepare(
                'INSERT INTO iam_schema_migrations (version, name, checksum) VALUES (?, ?, ?)'
            );

            for (const migration of pending) {
                try {
                    this.connection.exec(migration.sql);
                    insertApplied.run(migration.version, migration.name, migration.checksum);
                } catch {
                    throw new SqliteMigrationError('migration-failed', migration.version);
                }
            }

            return Object.freeze(pending.map(migration => migration.version));
        });

        try {
            return transaction.immediate();
        } catch (error) {
            if (error instanceof SqliteMigrationError) {
                throw error;
            }

            throw new SqliteMigrationError('database-error');
        }
    }

    /**
     * Read-only counterpart of `migrate()` for processes that must never change the schema: it validates the
     * history exactly like `migrate()` and fails when any bundled migration is still pending.
     */
    assertCurrent(): void {
        try {
            const history = this.connection
                .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'iam_schema_migrations'")
                .get();

            // A database nobody has migrated has no history at all: that is outdated, not a corrupt history.
            if (history === undefined) {
                throw new SqliteMigrationError('schema-outdated', this.migrations[0]?.version);
            }

            const pending = this.validateHistory(this.readAppliedMigrations());

            if (pending.length > 0) {
                throw new SqliteMigrationError('schema-outdated', pending[0]?.version);
            }
        } catch (error) {
            if (error instanceof SqliteMigrationError) {
                throw error;
            }

            throw new SqliteMigrationError('database-error');
        }
    }

    private readAppliedMigrations(): readonly AppliedMigration[] {
        try {
            return this.connection
                .prepare(
                    'SELECT version, name, checksum FROM iam_schema_migrations ORDER BY version ASC'
                )
                .all() as AppliedMigration[];
        } catch {
            throw new SqliteMigrationError('invalid-history');
        }
    }

    private validateHistory(applied: readonly AppliedMigration[]): readonly PreparedMigration[] {
        const appliedByVersion = new Map<number, AppliedMigration>();

        for (const record of applied) {
            if (
                !Number.isSafeInteger(record.version) ||
                record.version < 1 ||
                typeof record.name !== 'string' ||
                typeof record.checksum !== 'string' ||
                appliedByVersion.has(record.version)
            ) {
                throw new SqliteMigrationError('invalid-history', record.version);
            }

            appliedByVersion.set(record.version, record);
        }

        const knownVersions = new Set(this.migrations.map(migration => migration.version));

        for (const record of applied) {
            if (!knownVersions.has(record.version)) {
                throw new SqliteMigrationError('unknown-applied-version', record.version);
            }
        }

        let foundPending = false;
        const pending: PreparedMigration[] = [];

        for (const migration of this.migrations) {
            const record = appliedByVersion.get(migration.version);

            if (record === undefined) {
                foundPending = true;
                pending.push(migration);
                continue;
            }

            if (foundPending) {
                throw new SqliteMigrationError('history-gap', migration.version);
            }

            if (record.name !== migration.name || record.checksum !== migration.checksum) {
                throw new SqliteMigrationError('checksum-mismatch', migration.version);
            }
        }

        return pending;
    }
}

const prepareMigrations = (definitions: readonly SqliteMigrationDefinition[]): readonly PreparedMigration[] => {
    const prepared: PreparedMigration[] = [];
    const seenNames = new Set<string>();
    let previousVersion = 0;

    for (const definition of definitions) {
        if (
            !Number.isSafeInteger(definition.version) ||
            definition.version <= previousVersion ||
            definition.version < 1 ||
            definition.name.length === 0 ||
            definition.name.trim().length === 0 ||
            definition.sql.trim().length === 0 ||
            seenNames.has(definition.name)
        ) {
            throw new SqliteMigrationError('invalid-migration-set', definition.version);
        }

        const migration = Object.freeze({
            version: definition.version,
            name: definition.name,
            sql: definition.sql,
            checksum: createHash('sha256').update(definition.sql, 'utf8').digest('hex'),
        });

        prepared.push(migration);
        seenNames.add(migration.name);
        previousVersion = migration.version;
    }

    return Object.freeze(prepared);
};
