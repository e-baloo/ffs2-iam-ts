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

import { buildNumberedPage, normalizeNumberedPageRequest, type NumberedPage, type NumberedPageRequest } from '../pagination/NumberedPage';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';

export type ListCustomerRolesCommand = NumberedPageRequest &
    Readonly<{
        /** The session customer from an already authorized principal; a request can never name another one. */
        customerId: string;
    }>;

/** One role as administrators see it. Its rules are read per role by a later, separately authorized route. */
export type CustomerRoleListItem = Readonly<{
    id: string;
    name: string;
    allow_count: number;
    deny_count: number;
}>;

/**
 * Read-only, numbered-page list of one customer's customer-scoped roles. It does not authorize: the caller must
 * already hold `bc-iam:role.read` for this customer through the customer-operation decision (the route's guard),
 * and passes only the customer that decision resolved. Count and page are read in one transaction after the
 * customer filter, so a total never reveals another customer's roles. An invalid page request throws.
 */
export class ListCustomerRolesService {
    constructor(private readonly unitOfWork: IamUnitOfWorkPort) {}

    execute(command: ListCustomerRolesCommand): NumberedPage<CustomerRoleListItem> {
        const request = normalizeNumberedPageRequest(command);

        return this.unitOfWork.runInTransaction(transaction => {
            const { items, totalItems } = transaction.roles.listCustomerRoles({
                customerId: command.customerId,
                offset: (request.page - 1) * request.page_size,
                limit: request.page_size,
            });

            return buildNumberedPage(
                items.map(role =>
                    Object.freeze({
                        id: role.roleId,
                        name: role.name,
                        allow_count: role.allowCount,
                        deny_count: role.denyCount,
                    })
                ),
                totalItems,
                request
            );
        });
    }
}
