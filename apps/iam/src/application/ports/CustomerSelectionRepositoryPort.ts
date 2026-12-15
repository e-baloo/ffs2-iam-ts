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
import type { CustomerSessionAuthenticationEvidence } from './SessionRepositoryPort';
import type { SelectionCredentialDigest } from '../../types/SelectionCredentialDigest';
import type { UuidV7 } from '../../types/UuidV7';
import type { NumberedPage } from './OrganizationDirectoryPort';

/**
 * Closed V1 profile backed by the verified AuthenticationProof v1 contract.
 * No customer is eligible unless this profile is explicitly active.
 */
export type CustomerHumanAssuranceProfile = 'webauthn_uv_v1';
export const CUSTOMER_SELECTION_CONTEXT_MIN_TTL_MS = 1_000;
export const CUSTOMER_SELECTION_CONTEXT_MAX_TTL_MS = 5 * 60 * 1_000;

/** Safe customer option; status and internal membership/policy data are omitted. */
export interface CustomerSelectionOption {
    readonly id: CustomerId;
    readonly label: string;
}

export interface CustomerSelectionContextCreation {
    readonly contextId: UuidV7;
    readonly ticketDigest: SelectionCredentialDigest;
    readonly browserBindingDigest: SelectionCredentialDigest;
    readonly userId: string;
    readonly issuer: string;
    readonly subject: string;
    readonly connectionId: string;
    readonly userSecurityEpoch: number;
    readonly authenticationEvidence: CustomerSessionAuthenticationEvidence;
    readonly createdAtMs: number;
    readonly expiresAtMs: number;
}

export interface CustomerSelectionContext {
    readonly contextId: UuidV7;
    readonly userId: string;
    readonly issuer: string;
    readonly subject: string;
    readonly connectionId: string;
    readonly userSecurityEpoch: number;
    readonly authenticationEvidence: CustomerSessionAuthenticationEvidence;
    readonly createdAtMs: number;
    readonly expiresAtMs: number;
}

export interface CustomerSelectionContextLookup {
    readonly ticketDigest: SelectionCredentialDigest;
    readonly browserBindingDigest: SelectionCredentialDigest;
    readonly nowMs: number;
}

/**
 * Transaction-scoped storage for browser-bound, one-use selection contexts and
 * fail-closed eligibility reads. Callers must validate the OIDC callback and
 * trusted connection configuration; this port never verifies provider evidence,
 * grants access or creates a session. Context mutations belong in a use case
 * that appends the required approved audit/outbox evidence in the same unit of work.
 */
export interface CustomerSelectionRepositoryPort {
    /** Creates only when active User, exact external identity and security epoch still match. */
    createPendingContext(input: CustomerSelectionContextCreation): boolean;
    /** Reads only a pending, unexpired context with matching browser binding and current User epoch. */
    findPendingContext(input: CustomerSelectionContextLookup): CustomerSelectionContext | undefined;
    /**
     * Marks a context terminal inside the caller's transaction. Confirmation
     * must create the session in that same transaction; rollback restores the ticket.
     */
    finishPendingContext(
        input: CustomerSelectionContextLookup & { readonly outcome: 'confirmed' | 'cancelled' }
    ): CustomerSelectionContext | undefined;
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
    /** Rechecks one concrete customer against the exact User, identity, connection and assurance profile. */
    isEligibleCustomer(input: {
        readonly userId: string;
        readonly issuer: string;
        readonly subject: string;
        readonly connectionId: string;
        readonly assuranceProfile: CustomerHumanAssuranceProfile;
        readonly customerId: CustomerId;
    }): boolean;
    /** Rechecks target eligibility using the exact connection bound to an existing authenticated session. */
    isEligibleCustomerForSession(input: {
        readonly userId: string;
        readonly connectionId: string;
        /** Issuer resolved from trusted server-side connection configuration. */
        readonly issuer: string;
        readonly assuranceProfile: CustomerHumanAssuranceProfile;
        readonly customerId: CustomerId;
    }): boolean;
}
