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

import type { CustomerAccessTokenRuntimeConfigurationPort } from '../ports/CustomerAccessTokenRuntimeConfigurationPort';

/** Internal-only key reload operation; it has no HTTP controller or public DI export. */
export class ReloadCustomerAccessTokenRuntimeConfigurationService {
    constructor(private readonly configuration: CustomerAccessTokenRuntimeConfigurationPort) {}

    execute(): Readonly<{ status: 'reloaded' }> {
        this.configuration.reload();
        return Object.freeze({ status: 'reloaded' });
    }
}
