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
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';

type RoleOwnedByCustomer = Readonly<{ customerId: string; roleId: string }>;

export type ReadCustomerRoleCommand = RoleOwnedByCustomer;
export type ListRolePermissionsCommand = RoleOwnedByCustomer & NumberedPageRequest;

export type CustomerRoleDetail = Readonly<{
    id: string;
    name: string;
    scope: Readonly<{ kind: 'customer' }> | Readonly<{ kind: 'tenant'; tenant_id: string }>;
    allow_count: number;
    deny_count: number;
    created_at_ms: number;
    updated_at_ms: number;
}>;

export type RolePermissionListItem = Readonly<{ permission_id: string; effect: 'allow' | 'deny' }>;

/**
 * Read-only detail of one role of the caller's customer, and its exact rules as a numbered page. It does not
 * authorize: the caller must already hold `bc-iam:role.read` for this customer (the route's guard). A role owned by
 * another customer or by the platform, a missing role and a malformed id are all `undefined`, so ownership is never
 * revealed. The rules are a separate page rather than an embedded array, because a role can reference any number of
 * permissions and every collection read is bounded (ADR-029). An invalid page request throws.
 */
export class ReadCustomerRoleService {
    constructor(private readonly unitOfWork: IamUnitOfWorkPort) {}

    getRole(command: ReadCustomerRoleCommand): CustomerRoleDetail | undefined {
        return this.unitOfWork.runInTransaction(transaction => {
            const role = ownedRole(transaction, command);

            if (role === undefined || role.scope.kind === 'platform') {
                return undefined;
            }

            return Object.freeze({
                id: role.roleId,
                name: role.name,
                scope:
                    role.scope.kind === 'tenant'
                        ? Object.freeze({ kind: 'tenant' as const, tenant_id: role.scope.tenantKey.tenantId })
                        : Object.freeze({ kind: 'customer' as const }),
                allow_count: role.allowCount,
                deny_count: role.denyCount,
                created_at_ms: role.createdAtMs,
                updated_at_ms: role.updatedAtMs,
            });
        });
    }

    listRolePermissions(command: ListRolePermissionsCommand): NumberedPage<RolePermissionListItem> | undefined {
        const request = normalizeNumberedPageRequest(command);

        return this.unitOfWork.runInTransaction(transaction => {
            if (ownedRole(transaction, command) === undefined) {
                return undefined;
            }

            const { items, totalItems } = transaction.roles.listRolePermissions({
                roleId: command.roleId,
                offset: (request.page - 1) * request.page_size,
                limit: request.page_size,
            });

            return buildNumberedPage(
                items.map(rule => Object.freeze({ permission_id: rule.permissionId, effect: rule.effect })),
                totalItems,
                request
            );
        });
    }
}

/** The role only when it is owned by this customer at customer or tenant scope. */
const ownedRole = (transaction: IamTransactionPort, command: RoleOwnedByCustomer) => {
    const role = transaction.roles.findRoleDetail(command.roleId);
    const ownerCustomerId =
        role?.scope.kind === 'customer'
            ? role.scope.customerId
            : role?.scope.kind === 'tenant'
              ? role.scope.tenantKey.customerId
              : undefined;

    return ownerCustomerId !== undefined && ownerCustomerId === command.customerId ? role : undefined;
};
