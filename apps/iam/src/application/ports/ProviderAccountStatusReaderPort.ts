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

export type ProviderAccountStatus = 'enabled' | 'disabled' | 'not-found' | 'unavailable';

/**
 * Reads the authoritative enabled/disabled state of one human account at the upstream identity provider.
 * Only a confirmed `disabled` is a security signal: `not-found` and `unavailable` (network, authentication of the
 * reader, unexpected response) must never change IAM state. The reader serves exactly one issuer.
 */
export type ProviderAccountStatusReaderPort = {
    readonly issuer: string;
    readAccountStatus(subject: string): Promise<ProviderAccountStatus>;
};
