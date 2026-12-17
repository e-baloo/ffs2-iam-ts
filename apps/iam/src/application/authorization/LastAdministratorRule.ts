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

import type { IamTransactionPort } from '../ports/IamTransactionPort';
import { CUSTOMER_IAM_ADMIN_ROLE_NAME } from '../../domain/authorization/IamAdministrativePermissions';
import type { CustomerId } from '../../domain/identifiers';

/** The customer's predefined administrator role, if it exists (ADR-058). */
export const findCustomerAdministratorRoleId = (
    transaction: IamTransactionPort,
    customerId: CustomerId
): string | undefined =>
    transaction.roles.findRoleIdByScopeAndName(
        Object.freeze({ kind: 'customer' as const, customerId }),
        CUSTOMER_IAM_ADMIN_ROLE_NAME
    );

/**
 * The last-administrator rule (ADR-059/061). An administrator counts only while both the User and the customer
 * membership are active. This is true when `userId` is such an administrator and nobody else would remain, so
 * any change that removes their administrative effect (assignment removal, membership suspension) must be
 * refused. A holder who is already inactive is never "the last": withdrawing their access is always allowed.
 *
 * It reads the current state, so it must run in the same transaction as the change it guards; that is what keeps
 * two administrators from removing or suspending each other concurrently.
 */
export const wouldLeaveNoActiveAdministrator = (
    transaction: IamTransactionPort,
    input: Readonly<{ customerId: CustomerId; administratorRoleId: string; userId: string }>
): boolean => {
    const { customerId, administratorRoleId, userId } = input;

    if (
        !transaction.roles.hasUserRoleAssignment(userId, administratorRoleId) ||
        transaction.identities.findUserStatus(userId) !== 'active' ||
        transaction.memberships.findCustomerMembership(userId, customerId)?.status !== 'active'
    ) {
        return false;
    }

    return (
        transaction.roles.countActiveUserRoleHolders({
            roleId: administratorRoleId,
            customerId,
            excludingUserId: userId,
        }) === 0
    );
};
