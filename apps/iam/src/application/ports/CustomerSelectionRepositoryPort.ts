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

import type { CustomerId } from '../../domain/identifiers';
import type { NumberedPage } from './OrganizationDirectoryPort';

/**
 * Closed V1 profile backed by the verified AuthenticationProof v1 contract.
 * No customer is eligible unless this profile is explicitly active.
 */
export type CustomerHumanAssuranceProfile = 'webauthn_uv_v1';

/** Safe customer option; status and internal membership/policy data are omitted. */
export interface CustomerSelectionOption {
    readonly id: CustomerId;
    readonly label: string;
}

/**
 * Read-only transaction-scoped selection query. Its caller must first validate
 * the OIDC selection context and map verified evidence to `assuranceProfile`;
 * it never verifies provider evidence, grants access or creates a ticket/session.
 */
export interface CustomerSelectionRepositoryPort {
    listEligibleCustomers(input: {
        readonly userId: string;
        /** Exact subject identity returned by the verified OIDC callback. */
        readonly issuer: string;
        readonly subject: string;
        /** Must match a trusted server-side OIDC connection configuration. */
        readonly connectionId: string;
        readonly assuranceProfile: CustomerHumanAssuranceProfile;
        readonly page: number;
        readonly pageSize: number;
    }): NumberedPage<CustomerSelectionOption>;
}
