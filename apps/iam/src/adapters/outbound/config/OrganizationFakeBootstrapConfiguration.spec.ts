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
import { readOrganizationFakeBootstrapConfiguration } from './OrganizationFakeBootstrapConfiguration';

describe('readOrganizationFakeBootstrapConfiguration', () => {
    it('is off unless explicitly enabled', () => {
        expect(readOrganizationFakeBootstrapConfiguration({})).toEqual({ enabled: false });
        expect(readOrganizationFakeBootstrapConfiguration({ IAM_ORGANIZATION_FAKE_BOOTSTRAP: 'false' })).toEqual({
            enabled: false,
        });
        expect(readOrganizationFakeBootstrapConfiguration({ IAM_ORGANIZATION_FAKE_BOOTSTRAP: 'true' })).toEqual({
            enabled: true,
        });
    });

    it.each(['', 'TRUE', 'True', '1', 'yes', ' true', 'true '])('rejects %j without echoing the value', value => {
        expect(() => readOrganizationFakeBootstrapConfiguration({ IAM_ORGANIZATION_FAKE_BOOTSTRAP: value })).toThrow(
            'The Organization fake bootstrap configuration is invalid.'
        );
    });
});
