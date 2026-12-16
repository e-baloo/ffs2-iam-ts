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

import type { CustomerId } from '../../domain/identifiers';

/** Trusted resource and customer-approved catalog snapshot used only to construct a token ceiling. */
export type MachineTokenScopePolicySnapshot = {
    readonly resource: string;
    /** Exact permission IDs approved for this customer's receiving-BC resource. */
    readonly approvedPermissionIds: readonly string[];
};

/**
 * Resolves one exact resource and its approved catalog/scope ceiling for a customer.
 * Implementations must not derive this information from token-request fields alone.
 */
export type MachineTokenScopePolicyPort = {
    resolveApprovedPermissionIds(
        customerId: CustomerId,
        requestedResource: string
    ): Promise<MachineTokenScopePolicySnapshot | undefined>;
};
