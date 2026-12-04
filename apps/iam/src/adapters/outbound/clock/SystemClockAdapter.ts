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

import type { ClockPort } from '../../../application/ports/ClockPort';
import { parseUnixTimestampSeconds } from '../../../domain/durations';

/** Reads system UTC time only at the infrastructure boundary and emits whole seconds. */
export class SystemClockAdapter implements ClockPort {
    now() {
        return parseUnixTimestampSeconds(Math.floor(Date.now() / 1_000));
    }
}
