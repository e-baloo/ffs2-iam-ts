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
import { describe, expect, it } from 'vitest';
import { IAM_SQLITE_MIGRATIONS } from './SqliteMigrations';
import { SqliteApplicationRuntime } from './SqliteApplicationRuntime';
import { SqliteMigrationRunner } from './SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from './SqliteUnitOfWorkAdapter';

describe('SQLite application runtime and core schema', () => {
    it('applies the core schema on startup and validates its migration history on reopen', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-runtime-schema-'));
        const filename = join(directory, 'iam.sqlite');
        const firstRuntime = new SqliteApplicationRuntime(filename);
        firstRuntime.onApplicationShutdown();

        const unitOfWork = new SqliteUnitOfWorkAdapter(filename, () => undefined);

        try {
            expect(
                new SqliteMigrationRunner(
                    unitOfWork.connectionForInfrastructure,
                    IAM_SQLITE_MIGRATIONS
                ).migrate()
            ).toEqual([]);

            const tables = unitOfWork.connectionForInfrastructure
                .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
                .all()
                .map(row => (row as { readonly name: string }).name);

            expect(tables).toContain('users');
            expect(tables).toContain('external_identities');
            expect(tables).toContain('customer_refs');
            expect(tables).toContain('tenant_refs');
            expect(tables).toContain('customer_memberships');
            expect(tables).toContain('tenant_memberships');
        } finally {
            unitOfWork.close();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('enforces user identity uniqueness and same-customer membership/projection relationships', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-core-constraints-'));
        const filename = join(directory, 'iam.sqlite');
        const unitOfWork = new SqliteUnitOfWorkAdapter(filename, () => undefined);

        try {
            new SqliteMigrationRunner(
                unitOfWork.connectionForInfrastructure,
                IAM_SQLITE_MIGRATIONS
            ).migrate();

            const connection = unitOfWork.connectionForInfrastructure;

            connection
                .prepare(
                    'INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?)'
                )
                .run('user-1', 'active', 1, 1);
            connection
                .prepare(
                    'INSERT INTO external_identities (issuer, subject, user_id, created_at_ms) VALUES (?, ?, ?, ?)'
                )
                .run('https://idp.example', 'sub-1', 'user-1', 1);
            connection
                .prepare(
                    'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
                )
                .run('1000000001', 'Customer Alpha', 'active', 1, 1);
            connection
                .prepare(
                    'INSERT INTO tenant_refs (customer_id, tenant_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?)'
                )
                .run('1000000001', 'paris', 'Paris', 'active', 1, 1);
            connection
                .prepare(
                    'INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
                )
                .run('user-1', '1000000001', 'active', 1, 1);
            connection
                .prepare(
                    'INSERT INTO tenant_memberships (user_id, customer_id, tenant_id, created_at_ms) VALUES (?, ?, ?, ?)'
                )
                .run('user-1', '1000000001', 'paris', 1);

            expect(() =>
                connection
                    .prepare(
                        'INSERT INTO external_identities (issuer, subject, user_id, created_at_ms) VALUES (?, ?, ?, ?)'
                    )
                    .run('https://idp.example', 'sub-2', 'user-1', 2)
            ).toThrow();
            expect(() =>
                connection
                    .prepare(
                        'INSERT INTO tenant_memberships (user_id, customer_id, tenant_id, created_at_ms) VALUES (?, ?, ?, ?)'
                    )
                    .run('user-1', '1000000002', 'paris', 1)
            ).toThrow();
            expect(() =>
                connection
                    .prepare('UPDATE tenant_refs SET customer_id = ? WHERE customer_id = ? AND tenant_id = ?')
                    .run('1000000002', '1000000001', 'paris')
            ).toThrow(/immutable/);
            expect(() =>
                connection.prepare('DELETE FROM tenant_refs WHERE customer_id = ? AND tenant_id = ?').run('1000000001', 'paris')
            ).toThrow(/tombstones/);
        } finally {
            unitOfWork.close();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('refuses startup when the stored migration checksum no longer matches the bundled schema', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-runtime-checksum-'));
        const filename = join(directory, 'iam.sqlite');
        const unitOfWork = new SqliteUnitOfWorkAdapter(filename, () => undefined);

        try {
            new SqliteMigrationRunner(
                unitOfWork.connectionForInfrastructure,
                IAM_SQLITE_MIGRATIONS
            ).migrate();
            unitOfWork.connectionForInfrastructure
                .prepare('UPDATE iam_schema_migrations SET checksum = ? WHERE version = 1')
                .run('0'.repeat(64));
        } finally {
            unitOfWork.close();
        }

        try {
            expect(() => new SqliteApplicationRuntime(filename)).toThrow(/checksum-mismatch/);
        } finally {
            rmSync(directory, { recursive: true, force: true });
        }
    });
});
