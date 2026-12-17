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

import { parseCustomerId, parseTenantId } from '../../domain/identifiers';
import { parseMembershipSearchQuery } from '../../domain/memberships';
import { createTenantKey } from '../../domain/organization';
import { buildNumberedPage, normalizeNumberedPageRequest, type NumberedPage, type NumberedPageRequest } from '../pagination/NumberedPage';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';

export type ListCustomerMembershipsCommand = NumberedPageRequest &
    Readonly<{
        /** The session customer from an already authorized principal; a request can never name another one. */
        customerId: string;
        /** Optional plain-text label search (2–100 characters); invalid terms throw, they are never repaired. */
        q?: string;
    }>;

export type ListTenantMembershipsCommand = ListCustomerMembershipsCommand & Readonly<{ tenantId: string }>;

export type CustomerMembershipListItem = Readonly<{
    user_id: string;
    /** This customer's own display label for the member, or null when none was set. */
    label: string | null;
    status: 'active' | 'suspended';
    created_at_ms: number;
}>;

export type TenantMembershipListItem = Readonly<{ user_id: string; label: string | null; created_at_ms: number }>;

/**
 * Read-only numbered pages of one customer's memberships. It does not authorize: the caller must already hold
 * `bc-iam:membership.read` for this customer (the route's guard) and passes only the customer that decision
 * resolved. Items carry the internal User id only — never an external issuer/subject — and the scope filter runs
 * before count and page, so nothing about another customer's Users is observable. An invalid page request throws.
 */
export class ListMembershipsService {
    constructor(private readonly unitOfWork: IamUnitOfWorkPort) {}

    listCustomerMemberships(command: ListCustomerMembershipsCommand): NumberedPage<CustomerMembershipListItem> {
        const request = normalizeNumberedPageRequest(command);
        const search = readSearch(command.q);

        return this.unitOfWork.runInTransaction(transaction => {
            const { items, totalItems } = transaction.memberships.listCustomerMemberships({
                customerId: parseCustomerId(command.customerId),
                ...search,
                offset: (request.page - 1) * request.page_size,
                limit: request.page_size,
            });

            return buildNumberedPage(
                items.map(membership =>
                    Object.freeze({
                        user_id: membership.userId,
                        label: membership.label ?? null,
                        status: membership.status ?? 'active',
                        created_at_ms: membership.createdAtMs,
                    })
                ),
                totalItems,
                request
            );
        });
    }

    /** `undefined` when the tenant does not exist in this customer (or is not a valid tenant id). */
    listTenantMemberships(command: ListTenantMembershipsCommand): NumberedPage<TenantMembershipListItem> | undefined {
        const request = normalizeNumberedPageRequest(command);
        const search = readSearch(command.q);
        let tenantKey: ReturnType<typeof createTenantKey>;

        try {
            tenantKey = createTenantKey(parseCustomerId(command.customerId), parseTenantId(command.tenantId));
        } catch {
            return undefined;
        }

        return this.unitOfWork.runInTransaction(transaction => {
            if (transaction.memberships.findTenantStatus(tenantKey) === undefined) {
                return undefined;
            }

            const { items, totalItems } = transaction.memberships.listTenantMemberships({
                tenantKey,
                ...search,
                offset: (request.page - 1) * request.page_size,
                limit: request.page_size,
            });

            return buildNumberedPage(
                items.map(membership =>
                    Object.freeze({
                        user_id: membership.userId,
                        label: membership.label ?? null,
                        created_at_ms: membership.createdAtMs,
                    })
                ),
                totalItems,
                request
            );
        });
    }
}

const readSearch = (q: string | undefined): Readonly<{ search?: string }> =>
    q === undefined ? {} : { search: parseMembershipSearchQuery(q) };
