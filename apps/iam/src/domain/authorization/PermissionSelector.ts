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

import { z } from 'zod';

/**
 * V1 permission IDs use non-empty `:`/`.`-separated lowercase ASCII kebab-case
 * segments. BCs own the segment meaning, arity, and length; IAM only validates
 * this shared lexical form. Wildcard and prefix selectors are deferred.
 */
const permissionIdPattern = /^[a-z0-9]+(?:-[a-z0-9]+)*(?:[:.][a-z0-9]+(?:-[a-z0-9]+)*)*(?![\s\S])/;

/** A PermissionId on the wire: exact, lowercase, no wildcard. */
export const PermissionIdSchema = z.string().regex(permissionIdPattern);

export const isValidPermissionId = (permissionId: unknown): permissionId is string =>
    typeof permissionId === 'string' && permissionIdPattern.test(permissionId);

/** V1 role selectors and catalog IDs match exactly; no wildcard or prefix expansion is performed. */
export const permissionSelectorMatches = (selector: string, permissionId: string): boolean =>
    selector === permissionId && isValidPermissionId(selector);
