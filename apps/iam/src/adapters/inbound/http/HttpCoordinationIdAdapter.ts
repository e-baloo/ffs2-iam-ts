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

import type { IncomingHttpHeaders } from 'node:http';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { resolveCoordinationId } from '../../../application/correlation/resolveCoordinationId';
import type { UuidV7 } from '../../../types/UuidV7';
import { COORDINATION_ID_TRANSPORT_KEY } from '../coordination/coordinationIdTransportKey';

export const COORDINATION_ID_HEADER_NAME = COORDINATION_ID_TRANSPORT_KEY;

/** Resolves the optional trusted-header correlation value at an HTTP boundary. */
export class HttpCoordinationIdAdapter {
    constructor(private readonly uuidV7: UuidV7Port) {}

    resolve(headers: IncomingHttpHeaders): UuidV7 {
        const value = headers[COORDINATION_ID_HEADER_NAME];

        if (value !== undefined && typeof value !== 'string') {
            // Multiple values are ambiguous and must not be collapsed into a generated ID.
            throw new TypeError('HTTP coordination ID header is invalid.');
        }

        if (value === undefined) {
            return resolveCoordinationId(undefined, this.uuidV7);
        }

        try {
            return resolveCoordinationId(value, this.uuidV7);
        } catch {
            throw new TypeError('HTTP coordination ID header is invalid.');
        }
    }
}
