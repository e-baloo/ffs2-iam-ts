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

import { defineConfig } from 'vitest/config';
import base from './vite.config.js';

/** The opt-in load qualification (`pnpm qualify:load`): only `*.load.ts` files, one at a time, none of the default suite. */
export default defineConfig({
    ...base,
    test: {
        ...base.test,
        include: ['src/**/*.load.ts'],
        fileParallelism: false,
        testTimeout: 30 * 60_000,
        hookTimeout: 30 * 60_000,
    },
});
