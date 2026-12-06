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

export default defineConfig({
    build: {
        outDir: 'dist',
        emptyOutDir: true,
    },
    test: {
        environment: 'node',
        include: ['src/**/*.spec.tsx'],
    },
});
