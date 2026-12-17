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

const INVALID_CONFIGURATION_MESSAGE = 'The Organization fake bootstrap configuration is invalid.';

export type OrganizationFakeBootstrapConfiguration = Readonly<{ enabled: boolean }>;

/**
 * Reads the opt-in switch that seeds the local Organization projection from the fake snapshot at startup. It is off
 * unless `IAM_ORGANIZATION_FAKE_BOOTSTRAP` is exactly `true`: fictitious customers are never written to a durable
 * database without an explicit choice. Any other value fails startup without echoing it.
 */
export const readOrganizationFakeBootstrapConfiguration = (
    environment: NodeJS.ProcessEnv = process.env
): OrganizationFakeBootstrapConfiguration => {
    const value = environment.IAM_ORGANIZATION_FAKE_BOOTSTRAP;

    if (value !== undefined && value !== 'true' && value !== 'false') {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }

    return Object.freeze({ enabled: value === 'true' });
};
