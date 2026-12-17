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

import type { ApplyOrganizationEventCommand, OrganizationEventResult } from './ApplyOrganizationEventService';
import type { OrganizationDirectoryPort } from '../ports/OrganizationDirectoryPort';

export type OrganizationSnapshotBootstrapResult = Readonly<{
    customers: number;
    tenants: number;
    /** Per applied result, over customers and tenants together. */
    results: Readonly<Record<OrganizationEventResult, number>>;
}>;

type EventApplier = Readonly<{
    execute(
        command: ApplyOrganizationEventCommand
    ): { status: 'completed'; value: { result: OrganizationEventResult } } | { status: 'denied' };
}>;

const PAGE_SIZE = 100;

/**
 * Seeds the local Organization projection from the versioned fake source (docs/04), by applying every customer and
 * tenant of the directory as an ordinary source event at one fixed snapshot revision. It therefore inherits the
 * projection rules and adds none: only a revision newer than the stored one changes anything, so a restart is a
 * no-op, newer revisions and tombstones are never overwritten, and no User, membership, role or provider approval
 * is created. Customers come first so that no tenant needs the quarantine. Any rejected event fails the whole
 * bootstrap (the default dataset is trusted data, so a rejection is a defect); a rerun converges, because each
 * event is its own transaction.
 */
export class BootstrapOrganizationProjectionService {
    constructor(
        private readonly directory: OrganizationDirectoryPort,
        private readonly applier: EventApplier,
        /** Source revision of the snapshot; it must be raised whenever the fake data changes. */
        private readonly snapshotRevision: number
    ) {
        if (!Number.isSafeInteger(snapshotRevision) || snapshotRevision < 0) {
            throw new RangeError('Organization snapshot revision is invalid.');
        }
    }

    async run(): Promise<OrganizationSnapshotBootstrapResult> {
        const results: Record<OrganizationEventResult, number> = {
            created: 0,
            'status-changed': 0,
            updated: 0,
            stale: 0,
            tombstoned: 0,
            quarantined: 0,
        };
        const customerIds = [];
        let customers = 0;
        let tenants = 0;

        for await (const customer of pages(request => this.directory.listCustomers(request))) {
            customerIds.push(customer.id);
            customers += 1;
            this.apply(results, {
                eventId: this.eventId('customer', customer.id),
                entity: 'customer',
                customerId: customer.id,
                sourceRevision: this.snapshotRevision,
                status: customer.status,
                label: customer.label,
            });
        }

        for (const customerId of customerIds) {
            for await (const tenant of pages(request => this.directory.listTenants(customerId, request))) {
                tenants += 1;
                this.apply(results, {
                    eventId: this.eventId('tenant', customerId, tenant.slug),
                    entity: 'tenant',
                    customerId,
                    tenantId: tenant.slug,
                    sourceRevision: this.snapshotRevision,
                    status: tenant.status,
                    label: tenant.label,
                });
            }
        }

        return Object.freeze({ customers, tenants, results: Object.freeze(results) });
    }

    private apply(results: Record<OrganizationEventResult, number>, event: Record<string, unknown>): void {
        const outcome = this.applier.execute({ event });

        if (outcome.status !== 'completed') {
            throw new Error('Organization snapshot bootstrap event was rejected.');
        }

        results[outcome.value.result] += 1;
    }

    private eventId(...parts: readonly string[]): string {
        return ['fake-snapshot', `r${this.snapshotRevision}`, ...parts].join('-');
    }
}

async function* pages<TItem>(
    read: (request: { page: number; page_size: number }) => Promise<{
        items: readonly TItem[];
        pagination: { total_pages: number };
    }>
): AsyncGenerator<TItem> {
    for (let page = 1; ; page += 1) {
        const result = await read({ page, page_size: PAGE_SIZE });

        yield* result.items;

        if (page >= result.pagination.total_pages) {
            return;
        }
    }
}
