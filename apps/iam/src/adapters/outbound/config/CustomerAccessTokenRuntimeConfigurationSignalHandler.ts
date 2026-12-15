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

import type { OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { ReloadCustomerAccessTokenRuntimeConfigurationService } from '../../../application/configuration/ReloadCustomerAccessTokenRuntimeConfigurationService';

/** OS-level, same-process control for reload; never binds a network endpoint. */
export class CustomerAccessTokenRuntimeConfigurationSignalHandler implements OnModuleInit, OnModuleDestroy {
    private readonly handleSignal = (): void => {
        try {
            this.reloadConfiguration.execute();
            process.stderr.write('IAM customer access-token runtime configuration reloaded.\n');
        } catch {
            process.stderr.write('IAM customer access-token runtime configuration reload failed.\n');
        }
    };

    constructor(private readonly reloadConfiguration: ReloadCustomerAccessTokenRuntimeConfigurationService) {}

    onModuleInit(): void {
        process.on('SIGHUP', this.handleSignal);
    }

    onModuleDestroy(): void {
        process.off('SIGHUP', this.handleSignal);
    }
}
