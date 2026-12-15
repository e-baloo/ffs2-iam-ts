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
import { ReloadCustomerAccessTokenRuntimeConfigurationService } from '../../../application/configuration/ReloadCustomerAccessTokenRuntimeConfigurationService';
import { CustomerAccessTokenRuntimeConfigurationSignalHandler } from './CustomerAccessTokenRuntimeConfigurationSignalHandler';

describe('CustomerAccessTokenRuntimeConfigurationSignalHandler', () => {
    it('registers and removes only its SIGHUP listener', () => {
        const reload = vi.fn(() => Object.freeze({ status: 'reloaded' as const }));
        const handler = new CustomerAccessTokenRuntimeConfigurationSignalHandler(
            new ReloadCustomerAccessTokenRuntimeConfigurationService({ reload })
        );
        const existingListeners = new Set(process.listeners('SIGHUP'));
        const write = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);

        try {
            handler.onModuleInit();
            const addedListener = process.listeners('SIGHUP').find(listener => !existingListeners.has(listener));

            expect(addedListener).toBeDefined();
            addedListener?.call(process, 'SIGHUP');
            expect(reload).toHaveBeenCalledExactlyOnceWith();
            expect(write).toHaveBeenCalledExactlyOnceWith('IAM customer access-token runtime configuration reloaded.\n');

            handler.onModuleDestroy();
            expect(process.listeners('SIGHUP')).not.toContain(addedListener);
        } finally {
            handler.onModuleDestroy();
            write.mockRestore();
        }
    });

    it('reports only a generic failure when the configuration reload rejects', () => {
        const secretPath = '/run/secrets/private-key-with-sensitive-name.pem';
        const handler = new CustomerAccessTokenRuntimeConfigurationSignalHandler(
            new ReloadCustomerAccessTokenRuntimeConfigurationService({
                reload: () => {
                    throw new Error(`invalid configuration at ${secretPath}`);
                },
            })
        );
        const existingListeners = new Set(process.listeners('SIGHUP'));
        const write = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);

        try {
            handler.onModuleInit();
            const addedListener = process.listeners('SIGHUP').find(listener => !existingListeners.has(listener));

            expect(addedListener).toBeDefined();
            addedListener?.call(process, 'SIGHUP');
            expect(write).toHaveBeenCalledExactlyOnceWith('IAM customer access-token runtime configuration reload failed.\n');
            expect(String(write.mock.calls)).not.toContain(secretPath);
        } finally {
            handler.onModuleDestroy();
            write.mockRestore();
        }
    });
});
