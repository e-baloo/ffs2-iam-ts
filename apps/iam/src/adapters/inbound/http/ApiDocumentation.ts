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

import type { INestApplication } from '@nestjs/common';
import { SwaggerModule, type OpenAPIObject } from '@nestjs/swagger';

type HookRequest = Readonly<{ url: string }>;
type HookReply = { header(name: string, value: string): HookReply };
type HookRegistrar = { addHook(name: 'onSend', hook: (request: HookRequest, reply: HookReply, payload: unknown) => Promise<unknown>): void };

export const API_DOCUMENTATION_PATH = '/api-docs';
export const OPENAPI_DOCUMENT_PATH = '/api-docs/openapi.json';

/**
 * Same-origin documents only: scripts and styles come from IAM itself, nothing is framed, nothing is sent anywhere
 * else. (Swagger UI sets inline style attributes, which is why styles allow `'unsafe-inline'`; scripts never do.)
 */
const DOCUMENTATION_CONTENT_SECURITY_POLICY = [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "form-action 'none'",
].join('; ');

/**
 * Publishes the generated OpenAPI document and Swagger UI, readable without authentication (R40, ADR-030). Nest's
 * `SwaggerModule` only serves what it is given: the document is the one built from the Zod contracts, never one
 * derived from `@Api*` decorators. Calls made from the UI keep every guard, Origin and recent-proof check, and the UI
 * never persists an authorization value. `enabled = false` publishes nothing.
 */
export const publishApiDocumentation = (app: INestApplication, document: object, enabled: boolean): void => {
    if (!enabled) {
        return;
    }

    (app.getHttpAdapter().getInstance() as HookRegistrar).addHook('onSend', async (request, reply, payload) => {
        if (request.url === API_DOCUMENTATION_PATH || request.url.startsWith(`${API_DOCUMENTATION_PATH}/`)) {
            reply
                .header('Content-Security-Policy', DOCUMENTATION_CONTENT_SECURITY_POLICY)
                .header('X-Content-Type-Options', 'nosniff')
                .header('Referrer-Policy', 'no-referrer');
        }

        return payload;
    });

    SwaggerModule.setup(API_DOCUMENTATION_PATH, app, document as OpenAPIObject, {
        jsonDocumentUrl: OPENAPI_DOCUMENT_PATH,
        raw: ['json'],
        customSiteTitle: 'IAM HTTP API',
        swaggerOptions: { persistAuthorization: false, displayRequestDuration: true },
    });
};
