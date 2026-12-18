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

import { describe, expect, it } from 'vitest';
import { readOpenApiPublicationConfiguration } from './OpenApiPublicationConfiguration';

describe('readOpenApiPublicationConfiguration', () => {
    it('publishes the documentation by default and when asked to', () => {
        expect(readOpenApiPublicationConfiguration({})).toEqual({ enabled: true });
        expect(readOpenApiPublicationConfiguration({ IAM_OPENAPI_ENABLED: 'true' })).toEqual({ enabled: true });
    });

    it('hides it only for the exact value false', () => {
        expect(readOpenApiPublicationConfiguration({ IAM_OPENAPI_ENABLED: 'false' })).toEqual({ enabled: false });
    });

    it('fails startup on any other value without echoing it', () => {
        for (const value of ['', 'FALSE', 'True', '0', '1', 'no', ' false', 'secret-value']) {
            expect(() => readOpenApiPublicationConfiguration({ IAM_OPENAPI_ENABLED: value }), JSON.stringify(value)).toThrow(
                'The OpenAPI publication configuration is invalid.'
            );
        }

        expect(() => readOpenApiPublicationConfiguration({ IAM_OPENAPI_ENABLED: 'secret-value' })).not.toThrow(/secret-value/);
    });
});
