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

export type ListRoleAssignmentsCommand = NumberedPageRequest &
    Readonly<{
        /** The session customer from an already authorized principal; a request can never name another one. */
        customerId: string;
        roleId: string;
    }>;

export type RoleAssignmentListItem = Readonly<{
    principal_kind: 'user' | 'machine-principal';
    principal_id: string;
    /** The owning customer's display label for a User holder; always null for a machine principal. */
    label: string | null;
    created_at_ms: number;
}>;

/**
 * Read-only numbered page of who holds one role. It does not authorize: the caller must already hold
 * `bc-iam:assignment.read` for this customer (the route's guard). The role must be owned by that customer — at
 * customer or tenant scope — otherwise the answer is `undefined`, identical to an unknown role, so a role of
 * another customer or of the platform is indistinguishable from a missing one. Role check and page are one
 * transaction. An invalid page request throws.
 */
export class ListRoleAssignmentsService {
    constructor(private readonly unitOfWork: IamUnitOfWorkPort) {}

    execute(command: ListRoleAssignmentsCommand): NumberedPage<RoleAssignmentListItem> | undefined {
        const request = normalizeNumberedPageRequest(command);

        return this.unitOfWork.runInTransaction(transaction => {
            const role = transaction.roles.findRole(command.roleId);
            const ownerCustomerId =
                role?.scope.kind === 'customer'
                    ? role.scope.customerId
                    : role?.scope.kind === 'tenant'
                      ? role.scope.tenantKey.customerId
                      : undefined;

            if (ownerCustomerId === undefined || ownerCustomerId !== command.customerId) {
                return undefined;
            }

            const { items, totalItems } = transaction.roles.listRoleAssignments({
                roleId: command.roleId,
                customerId: command.customerId,
                offset: (request.page - 1) * request.page_size,
                limit: request.page_size,
            });

            return buildNumberedPage(
                items.map(assignment =>
                    Object.freeze({
                        principal_kind: assignment.principalKind,
                        principal_id: assignment.principalId,
                        label: assignment.label ?? null,
                        created_at_ms: assignment.createdAtMs,
                    })
                ),
                totalItems,
                request
            );
        });
    }
}
