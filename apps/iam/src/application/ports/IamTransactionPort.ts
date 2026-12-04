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

import type { AuditOutboxPort } from './AuditOutboxPort';
import type { UnitOfWorkPort } from './UnitOfWorkPort';

/** Transaction-scoped application services available to write use cases. */
export interface IamTransactionPort {
    readonly auditOutbox: AuditOutboxPort;
}

export interface IamUnitOfWorkPort extends UnitOfWorkPort<IamTransactionPort> {}
