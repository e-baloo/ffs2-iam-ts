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

export const isValidMachineClientIdentity = (issuer: string, clientIdentifier: string): boolean =>
    isExactNonEmptyValue(issuer) && isExactNonEmptyValue(clientIdentifier);

const isExactNonEmptyValue = (value: string): boolean =>
    value.length > 0 && value.trim().length > 0 && !value.includes('\0');
