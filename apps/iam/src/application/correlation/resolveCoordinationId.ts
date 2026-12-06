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

import type { UuidV7Port } from '../ports/UuidV7Port';
import { parseUuidV7, type UuidV7 } from '../../types/UuidV7';

/** Preserves a supplied UUIDv7 exactly; only an absent value invokes the generator. */
export const resolveCoordinationId = (value: string | undefined, uuidV7: UuidV7Port): UuidV7 =>
    value === undefined ? parseUuidV7(uuidV7.generate()) : parseUuidV7(value);
