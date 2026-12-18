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
import { IAM_SQLITE_MIGRATIONS } from './SqliteMigrations';
import { SqliteMigrationRunner } from './SqliteMigrationRunner';
import { SqlitePermissionCatalogAdministrationRepository } from './SqlitePermissionCatalogAdministrationRepository';
import { SqliteUnitOfWorkAdapter } from './SqliteUnitOfWorkAdapter';

const ALPHA = parseCustomerId('1000000001');
const BETA = parseCustomerId('1000000002');
const SHA = 'a'.repeat(64);
const PERMISSIONS = ['crm:orders.admin', 'crm:orders.read', 'crm:orders.write'];

describe('SqlitePermissionCatalogAdministrationRepository keyed lookups', () => {
    it('answers the same as the whole-catalog reads for every PermissionId, in and out of the catalog and approval', () => {
        withRepository(({ repository }) => {
            for (const permissionId of [...PERMISSIONS, 'crm:orders.purge', 'crm:orders', 'erp:orders.read', 'crm.orders.read', '', 'CRM:ORDERS.READ']) {
                const catalog = repository.findCatalog('crm');
                const approval = repository.findCustomerApproval(ALPHA, 'crm');

                expect(repository.findCatalogPermission('crm', permissionId) !== undefined, permissionId).toBe(
                    catalog?.permissionIds.includes(permissionId) === true
                );
                expect(repository.isPermissionApprovedForCustomer(ALPHA, 'crm', permissionId), permissionId).toBe(
                    approval?.permissionIds.includes(permissionId) === true
                );
            }

            expect(repository.findCatalogPermission('crm', 'crm:orders.read')).toEqual({ resourceIdentifier: 'urn:ffs2:crm' });
            expect(repository.isPermissionApprovedForCustomer(ALPHA, 'crm', 'crm:orders.read')).toBe(true);
            expect(repository.isPermissionApprovedForCustomer(ALPHA, 'crm', 'crm:orders.admin')).toBe(false);
        });
    });

    it('never mixes customers, namespaces or malformed inputs, and says no for them', () => {
        withRepository(({ repository }) => {
            expect(repository.isPermissionApprovedForCustomer(BETA, 'crm', 'crm:orders.read')).toBe(false);
            expect(repository.findCatalogPermission('unknown', 'unknown:orders.read')).toBeUndefined();
            expect(repository.findCatalogPermission('erp', 'crm:orders.read')).toBeUndefined();
            expect(repository.findCatalogPermission('Not A Namespace', 'crm:orders.read')).toBeUndefined();
            expect(repository.isPermissionApprovedForCustomer('not-a-customer' as typeof ALPHA, 'crm', 'crm:orders.read')).toBe(false);
            expect(repository.isPermissionApprovedForCustomer(ALPHA, 'Not A Namespace', 'crm:orders.read')).toBe(false);
        });
    });

    it('follows a new catalog revision and a revoked approval at once', () => {
        withRepository(({ repository }) => {
            repository.applyCatalogImport({
                catalogNamespace: 'crm',
                resourceIdentifier: 'urn:ffs2:crm',
                revision: { catalogVersion: 2, manifestSha256: 'b'.repeat(64) },
                permissionIds: ['crm:orders.read', 'crm:orders.write'],
                importedAtMs: 2,
                importedByOperatorUserId: 'operator-1',
            });

            // Whatever the import kept or removed, the keyed lookup agrees with the whole snapshot.
            expect(repository.findCatalogPermission('crm', 'crm:orders.admin') !== undefined).toBe(
                repository.findCatalog('crm')?.permissionIds.includes('crm:orders.admin') === true
            );

            expect(repository.revokeCustomerApproval({ customerId: ALPHA, catalogNamespace: 'crm' })).toBe(true);
            expect(repository.isPermissionApprovedForCustomer(ALPHA, 'crm', 'crm:orders.read')).toBe(false);
            expect(repository.findCatalogPermission('crm', 'crm:orders.read')).toBeDefined();
        });
    });

    it('uses the primary keys, so the cost does not depend on the size of the catalog or the approval', () => {
        withRepository(({ connection }) => {
            const plans = (sql: string, ...parameters: string[]): string =>
                (connection.prepare(`EXPLAIN QUERY PLAN ${sql}`).all(...parameters) as { detail: string }[]).map(row => row.detail).join('\n');

            const catalogPlan = plans(
                `SELECT permission_catalogs.resource_identifier FROM permission_catalog_entries
                 INNER JOIN permission_catalogs ON permission_catalogs.catalog_namespace = permission_catalog_entries.catalog_namespace
                 WHERE permission_catalog_entries.catalog_namespace = ? AND permission_catalog_entries.permission_id = ?`,
                'crm',
                'crm:orders.read'
            );
            const approvalPlan = plans(
                `SELECT 1 FROM customer_permission_catalog_approvals
                 INNER JOIN customer_permission_scope_approvals
                    ON customer_permission_scope_approvals.customer_id = customer_permission_catalog_approvals.customer_id
                    AND customer_permission_scope_approvals.catalog_namespace = customer_permission_catalog_approvals.catalog_namespace
                 WHERE customer_permission_catalog_approvals.customer_id = ? AND customer_permission_catalog_approvals.catalog_namespace = ?
                    AND customer_permission_scope_approvals.permission_id = ?`,
                ALPHA,
                'crm',
                'crm:orders.read'
            );

            for (const plan of [catalogPlan, approvalPlan]) {
                expect(plan).toMatch(/SEARCH/);
                expect(plan).not.toMatch(/SCAN/);
            }
        });
    });

    it('fails closed on a corrupt row it reads, instead of answering', () => {
        withRepository(({ repository, connection }) => {
            connection.pragma('foreign_keys = OFF');
            connection.exec('DROP TRIGGER IF EXISTS permission_catalog_entries_namespace_match');
            // A raw write that bypasses the application: an entry outside its catalog's namespace.
            connection.exec("INSERT INTO permission_catalog_entries (catalog_namespace, permission_id) VALUES ('crm', 'erp:orders.read')");

            expect(() => repository.findCatalogPermission('crm', 'erp:orders.read')).toThrow(TypeError);
            // Rows it does not read cannot make it fail: that is the point of a keyed lookup.
            expect(repository.findCatalogPermission('crm', 'crm:orders.read')).toBeDefined();
        });
    });
});

const withRepository = (
    run: (context: {
        repository: SqlitePermissionCatalogAdministrationRepository;
        connection: SqliteUnitOfWorkAdapter<undefined>['connectionForInfrastructure'];
    }) => void
): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-catalog-lookup-'));
    const unitOfWork = new SqliteUnitOfWorkAdapter(join(directory, 'iam.sqlite'), () => undefined);
    const connection = unitOfWork.connectionForInfrastructure;

    try {
        new SqliteMigrationRunner(connection, IAM_SQLITE_MIGRATIONS).migrate();
        connection.exec(`
            INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES ('operator-1', 'active', 1, 1);
            INSERT INTO platform_operator_bindings VALUES ('operator-1', 'active', 1, NULL);
            INSERT INTO customer_refs VALUES ('1000000001', 'Alpha', 'active', 1, 1);
            INSERT INTO customer_refs VALUES ('1000000002', 'Beta', 'active', 1, 1);
        `);

        const repository = new SqlitePermissionCatalogAdministrationRepository(connection);

        repository.applyCatalogImport({
            catalogNamespace: 'crm',
            resourceIdentifier: 'urn:ffs2:crm',
            revision: { catalogVersion: 1, manifestSha256: SHA },
            permissionIds: PERMISSIONS,
            importedAtMs: 1,
            importedByOperatorUserId: 'operator-1',
        });
        repository.applyCatalogImport({
            catalogNamespace: 'erp',
            resourceIdentifier: 'urn:ffs2:erp',
            revision: { catalogVersion: 1, manifestSha256: SHA },
            permissionIds: ['erp:orders.read'],
            importedAtMs: 1,
            importedByOperatorUserId: 'operator-1',
        });
        repository.replaceCustomerApproval({
            customerId: ALPHA,
            catalogNamespace: 'crm',
            permissionIds: ['crm:orders.read', 'crm:orders.write'],
            approvedAtMs: 1,
            approvedByOperatorUserId: 'operator-1',
        });
        run({ repository, connection });
    } finally {
        unitOfWork.close();
        rmSync(directory, { recursive: true, force: true });
    }
};
