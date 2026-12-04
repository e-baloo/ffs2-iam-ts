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

import type {
    CommonConfigScope,
    CustomerConfigPort,
    CustomerConfigScope,
    IamConfigKey,
} from '../../../application/ports/CustomerConfigPort';

/** V1 adapter that returns caller defaults without storage, overrides, or network access. */
export class DefaultConfigAdapter implements CustomerConfigPort {
    getConfig(
        _scope: CustomerConfigScope,
        _namespace: 'bc-iam',
        _key: IamConfigKey,
        defaultValue: string
    ): Promise<string>;
    getConfig(
        _scope: CommonConfigScope,
        _namespace: 'bc-audit',
        _key: 'AUDIT_RETENTION',
        defaultValue: string
    ): Promise<string>;
    async getConfig(
        _scope: CustomerConfigScope | CommonConfigScope,
        _namespace: 'bc-iam' | 'bc-audit',
        _key: IamConfigKey | 'AUDIT_RETENTION',
        defaultValue: string
    ): Promise<string> {
        return defaultValue;
    }
}
