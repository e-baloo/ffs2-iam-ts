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

import { describe, expect, it, vi } from 'vitest';
import type { CustomerAccessTokenRuntimeConfigurationPort } from '../ports/CustomerAccessTokenRuntimeConfigurationPort';
import { ReloadCustomerAccessTokenRuntimeConfigurationService } from './ReloadCustomerAccessTokenRuntimeConfigurationService';

describe('ReloadCustomerAccessTokenRuntimeConfigurationService', () => {
    it('performs only the internal reload operation and returns no configuration data', () => {
        const configuration: CustomerAccessTokenRuntimeConfigurationPort = { reload: vi.fn() };
        const service = new ReloadCustomerAccessTokenRuntimeConfigurationService(configuration);

        expect(service.execute()).toEqual({ status: 'reloaded' });
        expect(configuration.reload).toHaveBeenCalledExactlyOnceWith();
    });

    it('propagates a generic reload failure without replacing its source behavior', () => {
        const configuration: CustomerAccessTokenRuntimeConfigurationPort = {
            reload: () => {
                throw new Error('IAM customer access-token runtime configuration is invalid.');
            },
        };
        const service = new ReloadCustomerAccessTokenRuntimeConfigurationService(configuration);

        expect(() => service.execute()).toThrow('IAM customer access-token runtime configuration is invalid.');
    });
});
