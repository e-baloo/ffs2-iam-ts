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
import { createCustomerMembership, createTenantMembership } from '../../../domain/memberships';
import { parseCustomerId, parseTenantId, type CustomerId } from '../../../domain/identifiers';
import type { CustomerMembership, TenantMembership } from '../../../domain/memberships';
import { createTenantKey, type OrganizationStatus, type TenantKey } from '../../../domain/organization';
import type { MembershipRepositoryPort } from '../../../application/ports/IamTransactionPort';

interface CustomerMembershipRow {
    readonly user_id: string;
    readonly customer_id: string;
    readonly status: 'active' | 'suspended';
}

interface UserStatusRow {
    readonly status: 'active' | 'suspended' | 'deleted';
}

interface CustomerStatusRow {
    readonly status: 'active' | 'suspended' | 'deleted';
}

interface TenantMembershipRow {
    readonly user_id: string;
    readonly customer_id: string;
    readonly tenant_id: string;
}

/** Explicit SQLite mapping for membership data; instances are created per UoW transaction. */
export class SqliteMembershipRepository implements MembershipRepositoryPort {
    constructor(private readonly connection: Database.Database) {}

    findUserStatus(userId: string): 'active' | 'suspended' | 'deleted' | undefined {
        const row = this.connection.prepare('SELECT status FROM users WHERE user_id = ?').get(userId) as
            | UserStatusRow
            | undefined;

        return row?.status;
    }

    findCustomerStatus(customerId: CustomerId): OrganizationStatus | undefined {
        const row = this.connection.prepare('SELECT status FROM customer_refs WHERE customer_id = ?').get(customerId) as
            | CustomerStatusRow
            | undefined;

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

    createCustomerMembership(
        membership: CustomerMembership<string>,
        createdAtMs: number
    ): void {
        validateTimestamp(createdAtMs);
        this.connection
            .prepare(
                'INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
            )
            .run(membership.userId, membership.customerId, membership.status, createdAtMs, createdAtMs);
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

const validateTimestamp = (timestamp: number): void => {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
        throw new TypeError('Membership timestamp is invalid.');
    }
};
