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

import { transform } from '@swc/core';
import type { Plugin } from 'vite';
import { defineConfig } from 'vitest/config';

const nestTypeScriptTransform = (): Plugin => ({
    name: 'ffs2-nest-typescript-transform',
    enforce: 'pre',
    async transform(source, id) {
        const fileName = id.split('?', 1)[0];

        if (fileName === undefined || !fileName.endsWith('.ts') || /[\\/]node_modules[\\/]/.test(fileName)) {
            return null;
        }

        const result = await transform(source, {
            filename: fileName,
            sourceMaps: true,
            jsc: {
                parser: {
                    syntax: 'typescript',
                    decorators: true,
                },
                transform: {
                    legacyDecorator: true,
                    decoratorMetadata: true,
                },
                target: 'es2022',
            },
            module: {
                type: 'es6',
            },
        });

        return { code: result.code, map: result.map ?? null };
    },
});

export default defineConfig({
    plugins: [nestTypeScriptTransform()],
    build: {
        ssr: 'src/main.ts',
        target: 'es2022',
        outDir: 'dist',
        emptyOutDir: true,
        rollupOptions: {
            output: {
                format: 'es',
                entryFileNames: 'main.js',
            },
        },
    },
    test: {
        environment: 'node',
        include: ['src/**/*.spec.ts'],
    },
});
