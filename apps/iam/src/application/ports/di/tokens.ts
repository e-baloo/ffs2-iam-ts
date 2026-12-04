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

import { createDiToken } from '../../../types/DiToken';
import type { ClockPort } from '../ClockPort';
import type { DurationParserPort } from '../DurationParserPort';

/** Sole owner of shared technical token declarations in this application composition. */
export const COMMON_DI_TOKENS = Object.freeze({
    CLOCK: createDiToken<ClockPort>({ bc: 'common', binding: 'clock' }),
    DURATION_PARSER: createDiToken<DurationParserPort>({ bc: 'common', binding: 'duration-parser' }),
});
