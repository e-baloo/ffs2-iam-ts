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

import { randomUUIDv7 } from 'node:crypto';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { parseUuidV7 } from '../../../types/UuidV7';

/** Generates UUIDv7 identifiers using Node's cryptographic UUID implementation. */
export class NodeUuidV7Adapter implements UuidV7Port {
    generate() {
        return parseUuidV7(randomUUIDv7());
    }
}
