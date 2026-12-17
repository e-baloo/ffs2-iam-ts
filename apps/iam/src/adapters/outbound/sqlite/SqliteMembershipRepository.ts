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
    createCustomerMembership,
    createTenantMembership,
    foldMembershipSearchText,
    parseMembershipDisplayLabel,
} from '../../../domain/memberships';
import { parseCustomerId, parseTenantId, type CustomerId } from '../../../domain/identifiers';
import type { CustomerMembership, TenantMembership } from '../../../domain/memberships';
import { createTenantKey, type OrganizationStatus, type TenantKey } from '../../../domain/organization';
import type {
    MembershipListResult,
    MembershipRepositoryPort,
} from '../../../application/ports/IamTransactionPort';

type CustomerMembershipRow = {
    readonly user_id: string;
    readonly customer_id: string;
    readonly status: 'active' | 'suspended';
};

type CustomerStatusRow = {
    readonly status: 'active' | 'suspended' | 'deleted';
};

type TenantMembershipRow = {
    readonly user_id: string;
    readonly customer_id: string;
    readonly tenant_id: string;
};

const FOLD_FUNCTION = 'iam_fold_search';
const connectionsWithFoldFunction = new WeakSet<Database.Database>();

/** Registers the deterministic search-folding function once per connection (repositories are built per transaction). */
const ensureFoldFunction = (connection: Database.Database): void => {
    if (!connectionsWithFoldFunction.has(connection)) {
        connection.function(FOLD_FUNCTION, { deterministic: true }, (value: unknown) =>
            typeof value === 'string' ? foldMembershipSearchText(value) : null
        );
        connectionsWithFoldFunction.add(connection);
    }
};

/** Explicit SQLite mapping for membership data; instances are created per UoW transaction. */
export class SqliteMembershipRepository implements MembershipRepositoryPort {
    constructor(private readonly connection: Database.Database) {
        ensureFoldFunction(connection);
    }

    listCustomerMemberships(
        query: Readonly<{ customerId: CustomerId; search?: string; offset: number; limit: number }>
    ): MembershipListResult {
        assertWindow(query.offset, query.limit);
        // `instr` is a literal substring test: the term is data, never a LIKE pattern.
        const filter = `customer_id = @customerId AND (@search IS NULL OR instr(${FOLD_FUNCTION}(display_label), @search) > 0)`;
        const parameters = { customerId: query.customerId, search: searchTerm(query.search) };
        const total = this.connection
            .prepare(`SELECT count(*) AS total_items FROM customer_memberships WHERE ${filter}`)
            .get(parameters) as { readonly total_items: number };
        const rows = this.connection
            .prepare(
                `SELECT user_id, status, display_label, created_at_ms FROM customer_memberships
                  WHERE ${filter} ORDER BY user_id LIMIT @limit OFFSET @offset`
            )
            .all({ ...parameters, limit: query.limit, offset: query.offset }) as ReadonlyArray<{
            readonly user_id: string;
            readonly status: 'active' | 'suspended';
            readonly display_label: string | null;
            readonly created_at_ms: number;
        }>;

        return Object.freeze({
            items: Object.freeze(
                rows.map(row =>
                    Object.freeze({
                        userId: row.user_id,
                        status: row.status,
                        ...(row.display_label === null ? {} : { label: row.display_label }),
                        createdAtMs: row.created_at_ms,
                    })
                )
            ),
            totalItems: total.total_items,
        });
    }

    listTenantMemberships(
        query: Readonly<{ tenantKey: TenantKey; search?: string; offset: number; limit: number }>
    ): MembershipListResult {
        assertWindow(query.offset, query.limit);
        const { customerId, tenantId } = query.tenantKey;
        const from = `tenant_memberships t
                   LEFT JOIN customer_memberships c ON c.user_id = t.user_id AND c.customer_id = t.customer_id
                  WHERE t.customer_id = @customerId AND t.tenant_id = @tenantId
                    AND (@search IS NULL OR instr(${FOLD_FUNCTION}(c.display_label), @search) > 0)`;
        const parameters = { customerId, tenantId, search: searchTerm(query.search) };
        const total = this.connection
            .prepare(`SELECT count(*) AS total_items FROM ${from}`)
            .get(parameters) as { readonly total_items: number };
        const rows = this.connection
            .prepare(
                `SELECT t.user_id, c.display_label, t.created_at_ms FROM ${from}
                  ORDER BY t.user_id LIMIT @limit OFFSET @offset`
            )
            .all({ ...parameters, limit: query.limit, offset: query.offset }) as ReadonlyArray<{
            readonly user_id: string;
            readonly display_label: string | null;
            readonly created_at_ms: number;
        }>;

        return Object.freeze({
            items: Object.freeze(
                rows.map(row =>
                    Object.freeze({
                        userId: row.user_id,
                        ...(row.display_label === null ? {} : { label: row.display_label }),
                        createdAtMs: row.created_at_ms,
                    })
                )
            ),
            totalItems: total.total_items,
        });
    }

    findCustomerStatus(customerId: CustomerId): OrganizationStatus | undefined {
        const row = this.connection.prepare('SELECT status FROM customer_refs WHERE customer_id = ?').get(customerId) as
            | CustomerStatusRow
            | undefined;

        return row?.status;
    }

    findTenantStatus(key: TenantKey): OrganizationStatus | undefined {
        const row = this.connection
            .prepare('SELECT status FROM tenant_refs WHERE customer_id = ? AND tenant_id = ?')
            .get(key.customerId, key.tenantId) as CustomerStatusRow | undefined;

        return row?.status;
    }

    findCustomerMembership(userId: string, customerId: CustomerId): CustomerMembership<string> | undefined {
        const row = this.connection
            .prepare(
                'SELECT user_id, customer_id, status FROM customer_memberships WHERE user_id = ? AND customer_id = ?'
            )
            .get(userId, customerId) as CustomerMembershipRow | undefined;

        return row === undefined
            ? undefined
            : createCustomerMembership(row.user_id, parseCustomerId(row.customer_id), row.status);
    }

    findTenantMembership(userId: string, key: TenantKey): TenantMembership<string> | undefined {
        const row = this.connection
            .prepare(
                'SELECT user_id, customer_id, tenant_id FROM tenant_memberships WHERE user_id = ? AND customer_id = ? AND tenant_id = ?'
            )
            .get(userId, key.customerId, key.tenantId) as TenantMembershipRow | undefined;

        return row === undefined
            ? undefined
            : createTenantMembership(
                  row.user_id,
                  createTenantKey(parseCustomerId(row.customer_id), parseTenantId(row.tenant_id))
              );
    }

    setCustomerMembershipDisplayLabel(
        query: Readonly<{ userId: string; customerId: CustomerId; displayLabel: string | undefined; updatedAtMs: number }>
    ): 'changed' | 'unchanged' | 'missing' {
        validateTimestamp(query.updatedAtMs);
        const label = query.displayLabel === undefined ? null : parseMembershipDisplayLabel(query.displayLabel);
        const row = this.connection
            .prepare('SELECT display_label FROM customer_memberships WHERE user_id = ? AND customer_id = ?')
            .get(query.userId, query.customerId) as { readonly display_label: string | null } | undefined;

        if (row === undefined) {
            return 'missing';
        }

        if (row.display_label === label) {
            return 'unchanged';
        }

        this.connection
            .prepare(
                `UPDATE customer_memberships SET display_label = ?, updated_at_ms = max(updated_at_ms, ?)
                  WHERE user_id = ? AND customer_id = ?`
            )
            .run(label, query.updatedAtMs, query.userId, query.customerId);

        return 'changed';
    }

    setCustomerMembershipStatus(
        query: Readonly<{ userId: string; customerId: CustomerId; status: 'active' | 'suspended'; updatedAtMs: number }>
    ): 'changed' | 'unchanged' | 'missing' {
        validateTimestamp(query.updatedAtMs);

        if (query.status !== 'active' && query.status !== 'suspended') {
            throw new TypeError('Customer membership status is invalid.');
        }

        const row = this.connection
            .prepare('SELECT status FROM customer_memberships WHERE user_id = ? AND customer_id = ?')
            .get(query.userId, query.customerId) as { readonly status: string } | undefined;

        if (row === undefined) {
            return 'missing';
        }

        if (row.status === query.status) {
            return 'unchanged';
        }

        this.connection
            .prepare(
                `UPDATE customer_memberships SET status = ?, updated_at_ms = max(updated_at_ms, ?)
                  WHERE user_id = ? AND customer_id = ?`
            )
            .run(query.status, query.updatedAtMs, query.userId, query.customerId);

        return 'changed';
    }

    createCustomerMembership(
        membership: CustomerMembership<string>,
        createdAtMs: number,
        displayLabel?: string
    ): void {
        validateTimestamp(createdAtMs);
        this.connection
            .prepare(
                'INSERT INTO customer_memberships (user_id, customer_id, status, display_label, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?)'
            )
            .run(
                membership.userId,
                membership.customerId,
                membership.status,
                displayLabel === undefined ? null : parseMembershipDisplayLabel(displayLabel),
                createdAtMs,
                createdAtMs
            );
    }

    createTenantMembership(
        membership: TenantMembership<string>,
        createdAtMs: number
    ): void {
        validateTimestamp(createdAtMs);
        this.connection
            .prepare(
                'INSERT INTO tenant_memberships (user_id, customer_id, tenant_id, created_at_ms) VALUES (?, ?, ?, ?)'
            )
            .run(
                membership.userId,
                membership.key.customerId,
                membership.key.tenantId,
                createdAtMs
            );
    }
}

/** A folded search term must be non-empty text; anything else is a programming error, not a match-all. */
const searchTerm = (search: string | undefined): string | null => {
    if (search === undefined) {
        return null;
    }

    if (typeof search !== 'string' || search.length === 0) {
        throw new TypeError('Membership search term is invalid.');
    }

    return search;
};

const validateTimestamp = (timestamp: number): void => {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
        throw new TypeError('Membership timestamp is invalid.');
    }
};

const assertWindow = (offset: number, limit: number): void => {
    if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(limit) || limit < 1) {
        throw new TypeError('Membership list window is invalid.');
    }
};
