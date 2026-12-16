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

import type { MachineTokenScopePolicyPort, MachineTokenScopePolicySnapshot } from '../../../application/ports/MachineTokenScopePolicyPort';
import type { CustomerId } from '../../../domain/identifiers';
import type { IamUnitOfWorkPort } from '../../../application/ports/IamTransactionPort';

/** Resolves the token-scope ceiling from one current transaction-scoped SQLite snapshot. */
export class SqliteMachineTokenScopePolicyAdapter implements MachineTokenScopePolicyPort {
    constructor(private readonly unitOfWork: IamUnitOfWorkPort) {}

    async resolveApprovedPermissionIds(
        customerId: CustomerId,
        requestedResource: string
    ): Promise<MachineTokenScopePolicySnapshot | undefined> {
        return this.unitOfWork.runInTransaction(transaction =>
            transaction.machineTokenScopePolicy.resolveApprovedPermissionIds(customerId, requestedResource)
        );
    }
}
