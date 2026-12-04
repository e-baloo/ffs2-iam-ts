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

import type { TenantKey } from '../organization';

export type AllTenantTargetsDenialReason = 'empty-targets' | 'mixed-customers' | 'target-denied';

export type AllTenantTargetsDecision =
    | Readonly<{ allowed: true }>
    | Readonly<{ allowed: false; reason: AllTenantTargetsDenialReason }>;

/**
 * Aggregates independent per-target decisions without partial authorization.
 * Mixed-customer and empty target sets fail before invoking the checker.
 */
export const evaluateAllTenantTargets = (
    targets: readonly TenantKey[],
    allowsTarget: (target: TenantKey, index: number) => boolean
): AllTenantTargetsDecision => {
    if (targets.length === 0) {
        return Object.freeze({ allowed: false, reason: 'empty-targets' });
    }

    const customerId = targets[0]?.customerId;

    if (customerId === undefined || targets.some(target => target.customerId !== customerId)) {
        return Object.freeze({ allowed: false, reason: 'mixed-customers' });
    }

    const targetDecisions = targets.map((target, index) => allowsTarget(target, index));

    return targetDecisions.every(Boolean)
        ? Object.freeze({ allowed: true })
        : Object.freeze({ allowed: false, reason: 'target-denied' });
};
