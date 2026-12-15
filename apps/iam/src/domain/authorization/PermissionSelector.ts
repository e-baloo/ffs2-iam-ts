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

/**
 * V1 accepts exact role-selector/catalog-ID matches only. The BC owns the
 * permission grammar; IAM preserves its `:`/`.` path shape and treats every
 * segment as opaque. Wildcard and prefix selectors are deferred.
 */
export const permissionSelectorMatches = (selector: string, permissionId: string): boolean => {
    if (selector !== permissionId || selector.includes('*')) {
        return false;
    }

    return isWellFormedPermissionPath(selector);
};

const isWellFormedPermissionPath = (value: string): boolean => {
    if (value.length === 0) {
        return false;
    }

    let segmentStart = 0;

    for (let index = 0; index < value.length; index += 1) {
        const character = value[index];

        if (character !== ':' && character !== '.') {
            continue;
        }

        if (index === segmentStart) {
            return false;
        }

        segmentStart = index + 1;
    }

    return segmentStart !== value.length;
};
