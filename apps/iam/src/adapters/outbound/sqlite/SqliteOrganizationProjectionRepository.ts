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

import type Database from 'better-sqlite3';
import {
    ORGANIZATION_QUARANTINE_MAX_PER_CUSTOMER,
    ORGANIZATION_QUARANTINE_MAX_TOTAL,
    type OrganizationProjectionRecord,
    type OrganizationProjectionRepositoryPort,
    type QuarantineOutcome,
    type QuarantinedTenantEvent,
    type SaveCustomerProjectionInput,
    type SaveTenantProjectionInput,
} from '../../../application/ports/OrganizationProjectionRepositoryPort';
import { CustomerIdSchema, TenantIdSchema } from '../../../domain/identifiers';
import type { CustomerId, TenantId } from '../../../domain/identifiers';
import type { OrganizationStatus } from '../../../domain/organization';

type ProjectionRow = { readonly label: string; readonly status: string; readonly source_revision: number };

const STATUSES: ReadonlySet<string> = new Set(['active', 'suspended', 'deleted']);

/** Writes the Organization projection inside the caller's IAM transaction; revision fencing is also enforced per row. */
export class SqliteOrganizationProjectionRepository implements OrganizationProjectionRepositoryPort {
    constructor(private readonly connection: Database.Database) {}

    findCustomer(customerId: CustomerId): OrganizationProjectionRecord | undefined {
        if (!CustomerIdSchema.safeParse(customerId).success) {
            return undefined;
        }

        const row = this.connection
            .prepare('SELECT label, status, source_revision FROM customer_refs WHERE customer_id = ?')
            .get(customerId) as ProjectionRow | undefined;

        return row === undefined ? undefined : toRecord(row);
    }

    findTenant(customerId: CustomerId, tenantId: TenantId): OrganizationProjectionRecord | undefined {
        if (!CustomerIdSchema.safeParse(customerId).success || !TenantIdSchema.safeParse(tenantId).success) {
            return undefined;
        }

        const row = this.connection
            .prepare('SELECT label, status, source_revision FROM tenant_refs WHERE customer_id = ? AND tenant_id = ?')
            .get(customerId, tenantId) as ProjectionRow | undefined;

        return row === undefined ? undefined : toRecord(row);
    }

    saveCustomer(input: SaveCustomerProjectionInput): void {
        assertWritable(input);

        if (!CustomerIdSchema.safeParse(input.customerId).success) {
            throw new TypeError('Customer projection is invalid.');
        }

        const result = this.connection
            .prepare(
                `INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
                 VALUES (@customerId, @label, @status, @sourceRevision, @updatedAtMs)
                 ON CONFLICT (customer_id) DO UPDATE SET
                     label = excluded.label,
                     status = excluded.status,
                     source_revision = excluded.source_revision,
                     updated_at_ms = excluded.updated_at_ms
                 WHERE excluded.source_revision > customer_refs.source_revision`
            )
            .run(input);

        if (result.changes !== 1) {
            throw new RangeError('Customer projection revision is stale.');
        }
    }

    saveTenant(input: SaveTenantProjectionInput): void {
        assertWritable(input);

        if (!CustomerIdSchema.safeParse(input.customerId).success || !TenantIdSchema.safeParse(input.tenantId).success) {
            throw new TypeError('Tenant projection is invalid.');
        }

        const result = this.connection
            .prepare(
                `INSERT INTO tenant_refs (customer_id, tenant_id, label, status, source_revision, updated_at_ms)
                 VALUES (@customerId, @tenantId, @label, @status, @sourceRevision, @updatedAtMs)
                 ON CONFLICT (customer_id, tenant_id) DO UPDATE SET
                     label = excluded.label,
                     status = excluded.status,
                     source_revision = excluded.source_revision,
                     updated_at_ms = excluded.updated_at_ms
                 WHERE excluded.source_revision > tenant_refs.source_revision`
            )
            .run(input);

        if (result.changes !== 1) {
            throw new RangeError('Tenant projection revision is stale.');
        }
    }

    quarantineTenant(input: Parameters<OrganizationProjectionRepositoryPort['quarantineTenant']>[0]): QuarantineOutcome {
        assertWritable({ ...input, updatedAtMs: input.receivedAtMs });

        if (!CustomerIdSchema.safeParse(input.customerId).success || !TenantIdSchema.safeParse(input.tenantId).success) {
            throw new TypeError('Quarantined tenant event is invalid.');
        }

        const held = this.connection
            .prepare('SELECT 1 AS held FROM organization_quarantined_tenants WHERE customer_id = ? AND tenant_id = ?')
            .get(input.customerId, input.tenantId);

        if (held === undefined) {
            const counts = this.connection
                .prepare(
                    `SELECT count(*) AS total, coalesce(sum(customer_id = ?), 0) AS perCustomer
                     FROM organization_quarantined_tenants`
                )
                .get(input.customerId) as { total: number; perCustomer: number };

            if (
                counts.perCustomer >= ORGANIZATION_QUARANTINE_MAX_PER_CUSTOMER ||
                counts.total >= ORGANIZATION_QUARANTINE_MAX_TOTAL
            ) {
                return 'full';
            }
        }

        return this.connection
            .prepare(
                `INSERT INTO organization_quarantined_tenants (
                     customer_id, tenant_id, event_id, label, status, source_revision, received_at_ms
                 ) VALUES (@customerId, @tenantId, @eventId, @label, @status, @sourceRevision, @receivedAtMs)
                 ON CONFLICT (customer_id, tenant_id) DO UPDATE SET
                     event_id = excluded.event_id,
                     label = excluded.label,
                     status = excluded.status,
                     source_revision = excluded.source_revision,
                     received_at_ms = excluded.received_at_ms
                 WHERE excluded.source_revision > organization_quarantined_tenants.source_revision`
            )
            .run(input).changes === 1
            ? 'stored'
            : 'stale';
    }

    takeQuarantinedTenants(customerId: CustomerId): readonly QuarantinedTenantEvent[] {
        if (!CustomerIdSchema.safeParse(customerId).success) {
            return Object.freeze([]);
        }

        const rows = this.connection
            .prepare(
                `SELECT tenant_id, event_id, label, status, source_revision FROM organization_quarantined_tenants
                 WHERE customer_id = ? ORDER BY tenant_id`
            )
            .all(customerId) as readonly {
            tenant_id: string;
            event_id: string;
            label: string;
            status: string;
            source_revision: number;
        }[];

        this.connection.prepare('DELETE FROM organization_quarantined_tenants WHERE customer_id = ?').run(customerId);

        return Object.freeze(
            rows.map(row => {
                const tenantId = TenantIdSchema.parse(row.tenant_id);
                const record = toRecord(row);

                return Object.freeze({ tenantId, eventId: row.event_id, ...record });
            })
        );
    }
}

const toRecord = (row: ProjectionRow): OrganizationProjectionRecord => {
    if (!STATUSES.has(row.status) || !Number.isSafeInteger(row.source_revision) || row.source_revision < 0) {
        throw new TypeError('Organization projection row is invalid.');
    }

    return Object.freeze({ label: row.label, status: row.status as OrganizationStatus, sourceRevision: row.source_revision });
};

const assertWritable = (input: { label: string; status: string; sourceRevision: number; updatedAtMs: number }): void => {
    if (
        typeof input.label !== 'string' ||
        input.label.length === 0 ||
        !STATUSES.has(input.status) ||
        !Number.isSafeInteger(input.sourceRevision) ||
        input.sourceRevision < 0 ||
        !Number.isSafeInteger(input.updatedAtMs) ||
        input.updatedAtMs < 0
    ) {
        throw new TypeError('Organization projection write is invalid.');
    }
};
