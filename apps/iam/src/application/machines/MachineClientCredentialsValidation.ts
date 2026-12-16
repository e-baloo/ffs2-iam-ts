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

import type { MachineClientCredentials } from '../ports/MachineClientCredentialsAuthenticatorPort';

export const MAX_MACHINE_CLIENT_IDENTIFIER_LENGTH = 256;
export const MAX_MACHINE_CLIENT_SECRET_LENGTH = 4_096;

/** Validates the ephemeral credentials at the application boundary without exposing their values. */
export const isValidMachineClientCredentials = (value: unknown): value is MachineClientCredentials => {
    if (value === null || typeof value !== 'object') {
        return false;
    }

    const candidate = value as Record<string, unknown>;

    return (
        typeof candidate.clientIdentifier === 'string' &&
        candidate.clientIdentifier.length > 0 &&
        candidate.clientIdentifier.length <= MAX_MACHINE_CLIENT_IDENTIFIER_LENGTH &&
        candidate.clientIdentifier === candidate.clientIdentifier.trim() &&
        !candidate.clientIdentifier.includes('\0') &&
        typeof candidate.clientSecret === 'string' &&
        candidate.clientSecret.length > 0 &&
        candidate.clientSecret.length <= MAX_MACHINE_CLIENT_SECRET_LENGTH
    );
};
