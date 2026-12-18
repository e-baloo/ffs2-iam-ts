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

/**
 * IAM and the SPA must share one origin (docs/03, docs/05): the `__Host-` cookies, the exact `Origin` check and
 * the Keycloak redirect URI all assume it. In development the dev server therefore proxies `/auth` and `/admin` to a running
 * IAM. Point `IAM_DEV_PROXY_TARGET` at it, set the IAM's `IAM_HUMAN_HTTP_PUBLIC_ORIGIN` to this server's origin
 * and register `<origin>/auth/login/callback` as the human-login redirect URI. `changeOrigin` stays off so the
 * browser's `Origin` and `Host` reach IAM unchanged.
 */
const IAM_DEV_PROXY_TARGET = process.env.IAM_DEV_PROXY_TARGET ?? 'https://localhost:8443';

export default defineConfig({
    server: {
        proxy: {
            '/auth': { target: IAM_DEV_PROXY_TARGET, changeOrigin: false, secure: false },
            '/admin': { target: IAM_DEV_PROXY_TARGET, changeOrigin: false, secure: false },
        },
    },
    build: {
        outDir: 'dist',
        emptyOutDir: true,
    },
    test: {
        environment: 'node',
        include: ['src/**/*.spec.ts', 'src/**/*.spec.tsx'],
    },
});
