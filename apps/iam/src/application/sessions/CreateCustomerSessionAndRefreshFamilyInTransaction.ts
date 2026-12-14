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

import type { CustomerRefreshFamilyCreation, CustomerSessionCreation } from '../ports/SessionRepositoryPort';
import type { IamTransactionPort } from '../ports/IamTransactionPort';

export type CustomerSessionAndRefreshFamilyCreationOutcome =
    | Readonly<{ status: 'created'; refreshCredentialExpiresAtMs: number }>
    | Readonly<{ status: 'unavailable' }>;

/**
 * Persists the shared session/initial-refresh mechanics inside the caller's
 * transaction. Eligibility, proof, and audit decisions remain with the caller;
 * callers must turn `unavailable` into their own audited denial so the session
 * insert is rolled back with the transaction.
 */
export const createCustomerSessionAndRefreshFamilyInTransaction = (
    transaction: IamTransactionPort,
    input: Readonly<{
        session: CustomerSessionCreation;
        refreshFamily: Pick<
            CustomerRefreshFamilyCreation,
            'familyId' | 'initialCredentialDigest' | 'credentialLifetimeMs'
        >;
    }>
): CustomerSessionAndRefreshFamilyCreationOutcome => {
    if (!transaction.sessions.createCustomerSession(input.session)) {
        return Object.freeze({ status: 'unavailable' });
    }

    const refreshFamily = transaction.sessions.createCustomerRefreshFamily({
        ...input.refreshFamily,
        sessionId: input.session.sessionId,
        nowMs: input.session.createdAtMs,
    });

    return refreshFamily.status === 'created'
        ? Object.freeze({ status: 'created', refreshCredentialExpiresAtMs: refreshFamily.credentialExpiresAtMs })
        : Object.freeze({ status: 'unavailable' });
};
