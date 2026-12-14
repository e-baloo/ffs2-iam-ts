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
import { parseCustomerId } from '../../../domain/identifiers';
import type {
    CustomerHumanAssuranceProfile,
    CustomerSelectionOption,
    CustomerSelectionRepositoryPort,
} from '../../../application/ports/CustomerSelectionRepositoryPort';
import type { NumberedPage } from '../../../application/ports/OrganizationDirectoryPort';

interface EligibleCustomerRow {
    readonly customer_id: string;
    readonly label: string;
}

interface CountRow {
    readonly total_items: number;
}

const ELIGIBLE_CUSTOMER_QUERY = `
    FROM users
    INNER JOIN external_identities
        ON external_identities.user_id = users.user_id
        AND external_identities.issuer = ?
        AND external_identities.subject = ?
    INNER JOIN customer_memberships
        ON customer_memberships.user_id = users.user_id
        AND customer_memberships.status = 'active'
    INNER JOIN customer_refs
        ON customer_refs.customer_id = customer_memberships.customer_id
        AND customer_refs.status = 'active'
    INNER JOIN customer_oidc_connection_approvals
        ON customer_oidc_connection_approvals.customer_id = customer_refs.customer_id
        AND customer_oidc_connection_approvals.connection_id = ?
        AND customer_oidc_connection_approvals.issuer = ?
        AND customer_oidc_connection_approvals.status = 'active'
    INNER JOIN customer_human_authentication_policies
        ON customer_human_authentication_policies.customer_id = customer_refs.customer_id
        AND customer_human_authentication_policies.required_assurance_profile = ?
        AND customer_human_authentication_policies.status = 'active'
    WHERE users.user_id = ?
        AND users.status = 'active'
`;

/** SQLite query adapter; approvals and assurance policies must be explicitly present and active. */
export class SqliteCustomerSelectionRepository implements CustomerSelectionRepositoryPort {
    constructor(private readonly connection: Database.Database) {}

    listEligibleCustomers(input: {
        readonly userId: string;
        readonly issuer: string;
        readonly subject: string;
        readonly connectionId: string;
        readonly assuranceProfile: CustomerHumanAssuranceProfile;
        readonly page: number;
        readonly pageSize: number;
    }): NumberedPage<CustomerSelectionOption> {
        const offset = (input.page - 1) * input.pageSize;
        const endOffset = offset + input.pageSize;

        if (
            input.userId.length === 0 ||
            input.issuer.length === 0 ||
            input.subject.length === 0 ||
            input.connectionId.length === 0 ||
            input.connectionId.length > 128 ||
            input.connectionId !== input.connectionId.trim() ||
            !Number.isSafeInteger(input.page) ||
            input.page < 1 ||
            !Number.isSafeInteger(input.pageSize) ||
            input.pageSize < 10 ||
            input.pageSize > 100 ||
            !Number.isSafeInteger(offset) ||
            !Number.isSafeInteger(endOffset)
        ) {
            throw new TypeError('Eligible-customer query is invalid.');
        }

        const count = this.connection
            .prepare(`SELECT count(*) AS total_items ${ELIGIBLE_CUSTOMER_QUERY}`)
            .get(input.issuer, input.subject, input.connectionId, input.issuer, input.assuranceProfile, input.userId) as CountRow;
        const rows = this.connection
            .prepare(
                `SELECT customer_refs.customer_id, customer_refs.label ${ELIGIBLE_CUSTOMER_QUERY}
                ORDER BY customer_refs.customer_id ASC
                LIMIT ? OFFSET ?`
            )
            .all(
                input.issuer,
                input.subject,
                input.connectionId,
                input.issuer,
                input.assuranceProfile,
                input.userId,
                input.pageSize,
                offset
            ) as EligibleCustomerRow[];

        if (!Number.isSafeInteger(count.total_items) || count.total_items < 0) {
            throw new RangeError('Eligible-customer count exceeds the safe integer range.');
        }

        return Object.freeze({
            items: Object.freeze(
                rows.map(row => Object.freeze({ id: parseCustomerId(row.customer_id), label: row.label }))
            ),
            pagination: Object.freeze({
                page: input.page,
                page_size: input.pageSize,
                total_items: count.total_items,
                total_pages: Math.ceil(count.total_items / input.pageSize),
            }),
        });
    }
}
