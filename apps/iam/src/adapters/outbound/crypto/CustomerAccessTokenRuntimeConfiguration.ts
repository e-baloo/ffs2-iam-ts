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

import type { JoseCustomerAccessTokenConfiguration } from './JoseCustomerAccessTokenAdapter';
import type { JoseCustomerAccessTokenVerifierConfiguration } from './JoseCustomerAccessTokenVerifierAdapter';

export interface CustomerAccessTokenRuntimeConfiguration {
    readonly signing: JoseCustomerAccessTokenConfiguration | undefined;
    readonly verification: JoseCustomerAccessTokenVerifierConfiguration | undefined;
}
