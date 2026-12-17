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

import { numberedPageSchema } from '../../contracts/http/CommonHttpContract';
import {
    CustomerCatalogApprovalItemSchema,
    PermissionCatalogItemSchema,
} from '../../contracts/http/OperatorReadHttpContract';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseCustomerId } from '../../domain/identifiers';
import { ReadPermissionCatalogsService } from './ReadPermissionCatalogsService';

const ALPHA = parseCustomerId('1000000001');
const BETA = parseCustomerId('1000000002');
const HASH_CRM = 'c'.repeat(64);
const HASH_ERP = 'e'.repeat(64);

describe('ReadPermissionCatalogsService', () => {
    it('lists imported catalogs ordered by namespace, with counts, revision and provenance but no PermissionIds', () => {
        withFixture(({ service }) => {
            expect(service.listCatalogs()).toEqual({
                items: [
                    {
                        catalog_namespace: 'crm',
                        resource_identifier: 'https://api.example.test/crm',
                        revision: { catalog_version: 3, manifest_sha256: HASH_CRM },
                        permission_count: 3,
                        imported_at_ms: 10,
                        imported_by_operator_user_id: 'operator-1',
                    },
                    {
                        catalog_namespace: 'erp',
                        resource_identifier: 'https://api.example.test/erp',
                        revision: { catalog_version: 1, manifest_sha256: HASH_ERP },
                        permission_count: 0,
                        imported_at_ms: 20,
                        imported_by_operator_user_id: null,
                    },
                ],
                pagination: { page: 1, page_size: 25, total_items: 2, total_pages: 1 },
            });
            expect(numberedPageSchema(PermissionCatalogItemSchema).safeParse(service.listCatalogs()).success).toBe(true);
            expect(service.getCatalog('erp')).toMatchObject({
                catalog_namespace: 'erp',
                permission_count: 0,
            });
        });
    });

    it('reads one catalog and its PermissionIds as a separate ordered page, hiding unknown and malformed namespaces', () => {
        withFixture(({ service, addCrmPermissions }) => {
            addCrmPermissions(27);

            const first = service.listCatalogPermissions('crm', {
                page: 1,
                page_size: 10,
            });
            const last = service.listCatalogPermissions('crm', {
                page: 3,
                page_size: 10,
            });

            expect(first?.pagination).toEqual({
                page: 1,
                page_size: 10,
                total_items: 30,
                total_pages: 3,
            });
            expect(first?.items.map(item => item.permission_id)).toEqual(
                [...first!.items.map(item => item.permission_id)].sort()
            );
            expect(first?.items[0]).toEqual({ permission_id: 'crm:contact.admin' });
            expect(last?.items).toHaveLength(10);
            expect(service.listCatalogPermissions('crm', { page: 4, page_size: 10 })?.items).toEqual([]);

            for (const namespace of ['unknown', 'bc-iam', 'Bad Name', '', undefined as never]) {
                expect(service.getCatalog(namespace)).toBeUndefined();
                expect(service.listCatalogPermissions(namespace)).toBeUndefined();
            }
        });
    });

    it('lists one customer approvals with the current catalog revision and counts, never another customer', () => {
        withFixture(({ service }) => {
            expect(service.listCustomerApprovals(ALPHA)).toEqual({
                items: [
                    {
                        catalog_namespace: 'crm',
                        customer_id: ALPHA,
                        current_revision: { catalog_version: 3, manifest_sha256: HASH_CRM },
                        approved_permission_count: 2,
                        approved_at_ms: 30,
                        approved_by_operator_user_id: 'operator-2',
                    },
                    {
                        catalog_namespace: 'erp',
                        customer_id: ALPHA,
                        current_revision: { catalog_version: 1, manifest_sha256: HASH_ERP },
                        approved_permission_count: 0,
                        approved_at_ms: 31,
                        approved_by_operator_user_id: 'operator-2',
                    },
                ],
                pagination: { page: 1, page_size: 25, total_items: 2, total_pages: 1 },
            });
            expect(
                numberedPageSchema(CustomerCatalogApprovalItemSchema).safeParse(service.listCustomerApprovals(ALPHA)).success
            ).toBe(true);
            expect(service.listCustomerApprovals(BETA)?.items.map(item => item.catalog_namespace)).toEqual(['crm']);
            expect(service.listCustomerApprovals('1000000099')?.pagination.total_items).toBe(0); // unknown customer: empty
            expect(service.listCustomerApprovals('not-a-customer')).toBeUndefined();
        });
    });

    it('reads one approval and its scope PermissionIds, and answers undefined for anything not approved', () => {
        withFixture(({ service }) => {
            expect(service.getCustomerApproval(ALPHA, 'crm')).toMatchObject({
                approved_permission_count: 2,
            });
            expect(service.listCustomerApprovalPermissions(ALPHA, 'crm')?.items).toEqual([
                { permission_id: 'crm:contact.read' },
                { permission_id: 'crm:contact.write' },
            ]);
            expect(service.listCustomerApprovalPermissions(ALPHA, 'erp')?.items).toEqual([]); // approved with zero scopes
            expect(service.listCustomerApprovalPermissions(BETA, 'crm')?.items).toEqual([{ permission_id: 'crm:contact.read' }]);

            for (const [customerId, namespace] of [
                [BETA, 'erp'], // catalog exists, not approved for this customer
                [ALPHA, 'unknown'],
                [ALPHA, 'bc-iam'],
                ['not-a-customer', 'crm'],
            ] as const) {
                expect(service.getCustomerApproval(customerId, namespace)).toBeUndefined();
                expect(service.listCustomerApprovalPermissions(customerId, namespace)).toBeUndefined();
            }
        });
    });

    it('rejects an invalid page request instead of clamping it', () => {
        withFixture(({ service }) => {
            for (const request of [{ page: 0 }, { page: 1.5 }, { page_size: 9 }, { page_size: 101 }]) {
                expect(() => service.listCatalogs(request)).toThrow(TypeError);
                expect(() => service.listCatalogPermissions('crm', request)).toThrow(TypeError);
                expect(() => service.listCustomerApprovals(ALPHA, request)).toThrow(TypeError);
                expect(() => service.listCustomerApprovalPermissions(ALPHA, 'crm', request)).toThrow(TypeError);
            }
        });
    });
});

const withFixture = (
    run: (fixture: { service: ReadPermissionCatalogsService; addCrmPermissions: (count: number) => void }) => void
): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-catalog-read-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const writer = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);
    const db = writer.connectionForInfrastructure;

    try {
        const customer = db.prepare(
            "INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, 'active', 1, 1)"
        );
        customer.run(ALPHA, 'Alpha');
        customer.run(BETA, 'Beta');
        for (const userId of ['operator-1', 'operator-2']) {
            db.prepare(
                "INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, 'active', 0, 1, 1)"
            ).run(userId);
            db.prepare(
                "INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms) VALUES (?, 'active', 1, NULL)"
            ).run(userId);
        }

        db.prepare(
            `
            INSERT INTO permission_catalogs (
                catalog_namespace, resource_identifier, catalog_version, manifest_sha256, imported_at_ms, imported_by_operator_user_id
            ) VALUES ('crm', 'https://api.example.test/crm', 3, ?, 10, 'operator-1'),
                     ('erp', 'https://api.example.test/erp', 1, ?, 20, NULL)
        `
        ).run(HASH_CRM, HASH_ERP);
        db.prepare(
            "INSERT INTO permission_catalog_entries (catalog_namespace, permission_id) VALUES ('crm', 'crm:contact.read'), ('crm', 'crm:contact.write'), ('crm', 'crm:contact.admin')"
        ).run();

        const approve = (customerId: string, namespace: string, permissionIds: readonly string[], approvedAtMs: number) =>
            runtime.runInTransaction(tx =>
                tx.permissionCatalogs.replaceCustomerApproval({
                    customerId: parseCustomerId(customerId),
                    catalogNamespace: namespace,
                    permissionIds,
                    approvedAtMs,
                    approvedByOperatorUserId: 'operator-2',
                })
            );

        approve(ALPHA, 'crm', ['crm:contact.read', 'crm:contact.write'], 30);
        approve(ALPHA, 'erp', [], 31);
        approve(BETA, 'crm', ['crm:contact.read'], 32);

        run({
            service: new ReadPermissionCatalogsService(runtime),
            addCrmPermissions: count => {
                const insert = db.prepare(
                    "INSERT INTO permission_catalog_entries (catalog_namespace, permission_id) VALUES ('crm', ?)"
                );

                for (let index = 0; index < count; index += 1) {
                    insert.run(`crm:item-${index.toString().padStart(3, '0')}.read`);
                }
            },
        });
    } finally {
        writer.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
