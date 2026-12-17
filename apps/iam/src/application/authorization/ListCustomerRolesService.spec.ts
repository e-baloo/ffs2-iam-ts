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
import { CustomerRoleItemSchema } from '../../contracts/http/OperatorReadHttpContract';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from '../../adapters/outbound/sqlite/SqliteMigrations';
import { SqliteMigrationRunner } from '../../adapters/outbound/sqlite/SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import {
    CUSTOMER_IAM_ADMIN_PERMISSION_IDS,
    CUSTOMER_IAM_ADMIN_ROLE_NAME,
} from '../../domain/authorization/IamAdministrativePermissions';
import { parseCustomerId } from '../../domain/identifiers';
import { ListCustomerRolesService } from './ListCustomerRolesService';

const ALPHA = parseCustomerId('1000000001');
const BETA = parseCustomerId('1000000002');

describe('ListCustomerRolesService', () => {
    it('lists the predefined administrator role of the caller\'s customer with its rule counts', () => {
        withDatabase(runtime => {
            runtime.runInTransaction(tx => {
                tx.roles.createRole({
                    roleId: '018f47a2-7b3c-7def-8abc-00000000a101',
                    name: CUSTOMER_IAM_ADMIN_ROLE_NAME,
                    scope: { kind: 'customer', customerId: ALPHA },
                    permissionIds: CUSTOMER_IAM_ADMIN_PERMISSION_IDS,
                    deniedPermissionIds: [],
                    createdAtMs: 1,
                });
                tx.roles.createRole({
                    roleId: '018f47a2-7b3c-7def-8abc-00000000b101',
                    name: CUSTOMER_IAM_ADMIN_ROLE_NAME,
                    scope: { kind: 'customer', customerId: BETA },
                    permissionIds: CUSTOMER_IAM_ADMIN_PERMISSION_IDS,
                    deniedPermissionIds: [],
                    createdAtMs: 1,
                });
            });
            const service = new ListCustomerRolesService(runtime);

            expect(service.execute({ customerId: ALPHA })).toEqual({
                items: [{ id: '018f47a2-7b3c-7def-8abc-00000000a101', name: 'customer-iam-admin', allow_count: 5, deny_count: 0 }],
                pagination: { page: 1, page_size: 25, total_items: 1, total_pages: 1 },
            });
            expect(numberedPageSchema(CustomerRoleItemSchema).safeParse(service.execute({ customerId: ALPHA })).success).toBe(true);
            expect(service.execute({ customerId: parseCustomerId('1000000009') }).pagination.total_items).toBe(0);
        });
    });

    it('pages deterministically and rejects page requests outside the contract', () => {
        withDatabase(runtime => {
            runtime.runInTransaction(tx => {
                for (let index = 0; index < 12; index += 1) {
                    tx.roles.createRole({
                        roleId: `r-${String(index).padStart(2, '0')}`,
                        name: `role-${String(index).padStart(2, '0')}`,
                        scope: { kind: 'customer', customerId: ALPHA },
                        permissionIds: [],
                        deniedPermissionIds: [],
                        createdAtMs: 1,
                    });
                }
            });
            const service = new ListCustomerRolesService(runtime);
            const second = service.execute({ customerId: ALPHA, page: 2, page_size: 10 });

            expect(second.items.map(role => role.name)).toEqual(['role-10', 'role-11']);
            expect(second.pagination).toEqual({ page: 2, page_size: 10, total_items: 12, total_pages: 2 });
            expect(service.execute({ customerId: ALPHA, page: 3, page_size: 10 }).items).toEqual([]);

            for (const request of [{ page: 0 }, { page_size: 9 }, { page_size: 101 }]) {
                expect(() => service.execute({ customerId: ALPHA, ...request })).toThrow(TypeError);
            }
        });
    });
});

const withDatabase = (run: (runtime: SqliteApplicationRuntime) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-list-roles-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        const customer = bootstrap.connectionForInfrastructure.prepare(
            'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
        );
        customer.run(ALPHA, 'Customer Alpha', 'active', 1, 1);
        customer.run(BETA, 'Customer Beta', 'active', 1, 1);
    } finally {
        bootstrap.close();
    }

    const runtime = new SqliteApplicationRuntime(filename);

    try {
        run(runtime);
    } finally {
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
