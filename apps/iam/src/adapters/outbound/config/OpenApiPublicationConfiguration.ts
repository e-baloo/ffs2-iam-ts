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

const INVALID_CONFIGURATION_MESSAGE = 'The OpenAPI publication configuration is invalid.';

export type OpenApiPublicationConfiguration = Readonly<{ enabled: boolean }>;

/**
 * Reads the switch of the public API documentation (R40, ADR-030). It is on unless `IAM_OPENAPI_ENABLED` is exactly
 * `false`, so the documentation is published by default in V1 and can be cut without a code change. Any other value
 * fails startup without echoing it: a typo must not silently publish or hide the documentation.
 */
export const readOpenApiPublicationConfiguration = (environment: NodeJS.ProcessEnv = process.env): OpenApiPublicationConfiguration => {
    const value = environment.IAM_OPENAPI_ENABLED;

    if (value !== undefined && value !== 'true' && value !== 'false') {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    return Object.freeze({ enabled: value !== 'false' });
};
