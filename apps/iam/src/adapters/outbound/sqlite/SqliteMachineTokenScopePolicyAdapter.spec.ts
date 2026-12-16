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
import { parseCustomerId } from '../../../domain/identifiers';
import { SqliteMachineTokenScopePolicyAdapter } from './SqliteMachineTokenScopePolicyAdapter';
import { SqliteApplicationRuntime } from './SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from './SqliteUnitOfWorkAdapter';

const RESOURCE = 'https://api.example.test/orders';
const MANIFEST_SHA256 = 'a'.repeat(64);
const CUSTOMER_ALPHA = parseCustomerId('1000000001');
const CUSTOMER_BETA = parseCustomerId('1000000002');

describe('SQLite machine-token scope policy adapter', () => {
    it('resolves exact resource catalogs and per-customer approved scopes, failing closed when absent', async () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-machine-scope-policy-'));
        const filename = join(directory, 'iam.sqlite');
        const runtime = new SqliteApplicationRuntime(filename);
        const writer = new SqliteUnitOfWorkAdapter(filename, () => undefined);

        try {
            const connection = writer.connectionForInfrastructure;
            connection.prepare(`
                INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
                VALUES (?, 'Synthetic machine policy customer', 'active', 1, 1)
            `).run(CUSTOMER_ALPHA);
            connection.prepare(`
                INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
                VALUES (?, 'Synthetic machine policy customer', 'active', 1, 1)
            `).run(CUSTOMER_BETA);
            connection.prepare(`
                INSERT INTO permission_catalogs (
                    catalog_namespace, resource_identifier, catalog_version, manifest_sha256, imported_at_ms
                ) VALUES ('orders', ?, 1, ?, 5)
            `).run(RESOURCE, MANIFEST_SHA256);
            connection.prepare(`
                INSERT INTO permission_catalog_entries (catalog_namespace, permission_id)
                VALUES ('orders', 'orders:order.read'), ('orders', 'orders:order.write')
            `).run();
            connection.prepare(`
                INSERT INTO customer_permission_catalog_approvals (
                    customer_id, catalog_namespace, approved_at_ms
                ) VALUES (?, 'orders', 10)
            `).run(CUSTOMER_ALPHA);
            connection.prepare(`
                INSERT INTO customer_permission_scope_approvals (
                    customer_id, catalog_namespace, permission_id, approved_at_ms
                ) VALUES (?, 'orders', 'orders:order.read', 11)
            `).run(CUSTOMER_ALPHA);

            const policies = new SqliteMachineTokenScopePolicyAdapter(runtime);

            expect(
                runtime.runInTransaction(transaction => transaction.machineTokenScopePolicy.findCatalogRevision('orders'))
            ).toEqual({ catalogVersion: 1, manifestSha256: MANIFEST_SHA256 });

            await expect(policies.resolveApprovedPermissionIds(CUSTOMER_ALPHA, RESOURCE)).resolves.toEqual({
                resource: RESOURCE,
                approvedPermissionIds: ['orders:order.read'],
            });
            await expect(policies.resolveApprovedPermissionIds(CUSTOMER_BETA, RESOURCE)).resolves.toEqual({
                resource: RESOURCE,
                approvedPermissionIds: [],
            });
            await expect(
                policies.resolveApprovedPermissionIds(CUSTOMER_ALPHA, 'https://api.example.test/other')
            ).resolves.toBeUndefined();

            expect(() =>
                connection.prepare(`
                    INSERT INTO customer_permission_scope_approvals (
                        customer_id, catalog_namespace, permission_id, approved_at_ms
                    ) VALUES (?, 'orders', 'orders:order.refund', 12)
                `).run(CUSTOMER_ALPHA)
            ).toThrow();
            expect(() =>
                connection.prepare(`
                    INSERT INTO permission_catalog_entries (catalog_namespace, permission_id)
                    VALUES ('orders', 'billing:invoice.read')
                `).run()
            ).toThrow(/does not belong to catalog namespace/);
            expect(() =>
                connection.prepare(`
                    DELETE FROM permission_catalog_entries
                    WHERE catalog_namespace = 'orders' AND permission_id = 'orders:order.read'
                `).run()
            ).toThrow();
            expect(() =>
                connection.prepare(`
                    UPDATE permission_catalogs
                    SET resource_identifier = 'https://api.example.test/other'
                    WHERE catalog_namespace = 'orders'
                `).run()
            ).toThrow(/identity is immutable/);
            expect(() =>
                connection.prepare(`
                    UPDATE permission_catalogs SET catalog_version = 0 WHERE catalog_namespace = 'orders'
                `).run()
            ).toThrow();
            expect(() =>
                connection.prepare(`
                    UPDATE permission_catalogs
                    SET catalog_version = 1, manifest_sha256 = ?
                    WHERE catalog_namespace = 'orders'
                `).run('b'.repeat(64))
            ).toThrow(/revision is stale or conflicting/);
            connection.prepare(`
                UPDATE permission_catalogs
                SET catalog_version = 2, manifest_sha256 = ?, imported_at_ms = 20
                WHERE catalog_namespace = 'orders'
            `).run('b'.repeat(64));
            expect(() =>
                connection.prepare(`
                    UPDATE permission_catalogs
                    SET catalog_version = 1, manifest_sha256 = ?
                    WHERE catalog_namespace = 'orders'
                `).run(MANIFEST_SHA256)
            ).toThrow(/revision is stale or conflicting/);
        } finally {
            writer.close();
            runtime.onApplicationShutdown();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('does not resolve policy for an inactive customer', async () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-machine-scope-policy-inactive-'));
        const filename = join(directory, 'iam.sqlite');
        const runtime = new SqliteApplicationRuntime(filename);
        const writer = new SqliteUnitOfWorkAdapter(filename, () => undefined);

        try {
            writer.connectionForInfrastructure.prepare(`
                INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
                VALUES (?, 'Suspended customer', 'suspended', 1, 1)
            `).run(CUSTOMER_ALPHA);
            writer.connectionForInfrastructure.prepare(`
                INSERT INTO permission_catalogs (
                    catalog_namespace, resource_identifier, catalog_version, manifest_sha256, imported_at_ms
                ) VALUES ('orders', ?, 1, ?, 5)
            `).run(RESOURCE, MANIFEST_SHA256);

            await expect(
                new SqliteMachineTokenScopePolicyAdapter(runtime).resolveApprovedPermissionIds(CUSTOMER_ALPHA, RESOURCE)
            ).resolves.toBeUndefined();
        } finally {
            writer.close();
            runtime.onApplicationShutdown();
            rmSync(directory, { recursive: true, force: true });
        }
    });
});
