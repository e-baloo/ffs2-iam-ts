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

import { MODULE_METADATA } from '@nestjs/common/constants';
import { AppModule } from '../../../app.module';
import { buildOpenApiDocument } from './OpenApiDocumentBuilder';

/** Title, version and description of the generated IAM HTTP API document. */
export const IAM_OPENAPI_INFO = Object.freeze({
    title: 'IAM HTTP API',
    version: '0.0.0-draft',
    description:
        'Generated from the Nest controllers and the Zod contracts attached with @ApiContract; do not edit by hand. ' +
        'Every operation states how it authenticates. Reading this document needs no credential; calling an operation keeps its ' +
        'authentication, authorization, Origin and recent-proof requirements.',
});

/** The document of every controller the application registers; the one the repository commits and IAM serves. */
export const buildIamOpenApiDocument = (): ReturnType<typeof buildOpenApiDocument> =>
    buildOpenApiDocument(
        Reflect.getMetadata(MODULE_METADATA.CONTROLLERS, AppModule) as Parameters<typeof buildOpenApiDocument>[0],
        IAM_OPENAPI_INFO
    );
