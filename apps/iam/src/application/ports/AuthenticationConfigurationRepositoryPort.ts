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
import type { CustomerHumanAssuranceProfile } from './CustomerSelectionRepositoryPort';

export type AuthenticationConfigurationState = 'active' | 'revoked';

/**
 * Transaction-scoped writes of the two per-customer facts that make a normal human login eligible: an approved OIDC
 * connection and an active assurance policy. Reads for eligibility stay in the customer-selection repository.
 * Both setters report whether the stored state really changed, so a repeated command writes no audit evidence.
 */
export type AuthenticationConfigurationRepositoryPort = {
    /**
     * Makes the approval of one connection `active` for the customer, creating it or re-activating a revoked one and
     * pinning the configured issuer. Revoking only touches an existing approval. The customer must exist.
     */
    setConnectionApproval(
        input: Readonly<{
            customerId: CustomerId;
            connectionId: string;
            issuer: string;
            status: AuthenticationConfigurationState;
            atMs: number;
        }>
    ): 'changed' | 'unchanged';
    /** Same contract for the customer's single required assurance profile. */
    setAssurancePolicy(
        input: Readonly<{
            customerId: CustomerId;
            profile: CustomerHumanAssuranceProfile;
            status: AuthenticationConfigurationState;
            atMs: number;
        }>
    ): 'changed' | 'unchanged';
};
