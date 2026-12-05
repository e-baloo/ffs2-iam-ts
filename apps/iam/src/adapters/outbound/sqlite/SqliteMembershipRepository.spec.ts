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
import { createCustomerMembership, createTenantMembership } from '../../../domain/memberships';
import { parseCustomerId, parseTenantId } from '../../../domain/identifiers';
import { createTenantKey } from '../../../domain/organization';
import { SqliteApplicationRuntime } from './SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from './SqliteMigrations';
import { SqliteMigrationRunner } from './SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from './SqliteUnitOfWorkAdapter';

const customerAlpha = parseCustomerId('1000000001');
const parisKey = createTenantKey(customerAlpha, parseTenantId('paris'));

describe('SQLite membership repository', () => {
    it('persists and reads customer and tenant memberships in one application transaction', () => {
        withSeededDatabase(filename => {
            const runtime = new SqliteApplicationRuntime(filename);
            const customerMembership = createCustomerMembership('user-1', customerAlpha, 'active');
            const tenantMembership = createTenantMembership('user-1', parisKey);

            try {
                runtime.runInTransaction(transaction => {
                    transaction.memberships.createCustomerMembership(customerMembership, 1_000);
                    transaction.memberships.createTenantMembership(tenantMembership, 1_000);
                    transaction.auditOutbox.append({
                        eventId: 'membership-created-1',
                        schemaVersion: 1,
                        occurredAtMs: 1_000,
                        action: 'membership.customer.created',
                        reasonCode: 'completed',
                        origin: 'internal',
                        subject: { type: 'tenant-membership', id: 'user-1:1000000001:paris' },
                    });
                });

                expect(
                    runtime.runInTransaction(transaction =>
                        transaction.memberships.findCustomerMembership('user-1', customerAlpha)
                    )
                ).toEqual(customerMembership);
                expect(
                    runtime.runInTransaction(transaction =>
                        transaction.memberships.findTenantMembership('user-1', parisKey)
                    )
                ).toEqual(tenantMembership);
            } finally {
                runtime.onApplicationShutdown();
            }
        });
    });

    it('relies on database constraints to reject tenant memberships without their customer membership', () => {
        withSeededDatabase(filename => {
            const runtime = new SqliteApplicationRuntime(filename);

            try {
                expect(() =>
                    runtime.runInTransaction(transaction =>
                        transaction.memberships.createTenantMembership(
                            createTenantMembership('user-1', parisKey),
                            1_000
                        )
                    )
                ).toThrow();

                expect(
                    runtime.runInTransaction(transaction =>
                        transaction.memberships.findTenantMembership('user-1', parisKey)
                    )
                ).toBeUndefined();
            } finally {
                runtime.onApplicationShutdown();
            }
        });
    });

    it('rejects invalid write timestamps before touching the database', () => {
        withSeededDatabase(filename => {
            const runtime = new SqliteApplicationRuntime(filename);

            try {
                expect(() =>
                    runtime.runInTransaction(transaction =>
                        transaction.memberships.createCustomerMembership(
                            createCustomerMembership('user-1', customerAlpha, 'active'),
                            Number.NaN
                        )
                    )
                ).toThrow('Membership timestamp is invalid.');

                expect(
                    runtime.runInTransaction(transaction =>
                        transaction.memberships.findCustomerMembership('user-1', customerAlpha)
                    )
                ).toBeUndefined();
            } finally {
                runtime.onApplicationShutdown();
            }
        });
    });
});

const withSeededDatabase = (run: (filename: string) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-membership-repository-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        bootstrap.connectionForInfrastructure
            .prepare(
                'INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?)'
            )
            .run('user-1', 'active', 1, 1);
        bootstrap.connectionForInfrastructure
            .prepare(
                'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
            )
            .run('1000000001', 'Customer Alpha', 'active', 1, 1);
        bootstrap.connectionForInfrastructure
            .prepare(
                'INSERT INTO tenant_refs (customer_id, tenant_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?)'
            )
            .run('1000000001', 'paris', 'Paris', 'active', 1, 1);

        run(filename);
    } finally {
        bootstrap.close();
        rmSync(directory, { recursive: true, force: true });
    }
};
