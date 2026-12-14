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

import { AuthenticationProofV1Schema } from '../authentication/AuthenticationProof';
import type { VerifiedAuthenticationEvidence } from '../authentication/AuthenticationEvidencePort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';

export interface ResolveExistingUserForLoginCommand {
    /** Must be produced by the completed, server-validated OIDC callback. */
    readonly verifiedAuthenticationEvidence: VerifiedAuthenticationEvidence;
}

/**
 * Deliberately collapses unknown and inactive identities into one outcome so
 * callers cannot use this application result as an account-enumeration signal.
 */
export type ExistingUserForLoginResolution =
    | { readonly status: 'resolved'; readonly userId: string; readonly userSecurityEpoch: number }
    | { readonly status: 'unavailable' };

/**
 * Resolves only administratively provisioned, active IAM Users by the exact
 * verified `(issuer, sub)` pair. It never links by email, provisions an
 * identity, selects a customer, creates a session, or issues a token.
 */
export class ResolveExistingUserForLoginService {
    constructor(private readonly unitOfWork: IamUnitOfWorkPort) {}

    execute(command: ResolveExistingUserForLoginCommand): ExistingUserForLoginResolution {
        const evidence = readVerifiedEvidence(command?.verifiedAuthenticationEvidence);

        if (evidence === undefined) {
            throw new TypeError('Existing-user login resolution command is invalid.');
        }

        return this.unitOfWork.runInTransaction(transaction => {
            const userId = transaction.identities.findUserIdByExternalIdentity(evidence.issuer, evidence.subject);

            if (userId === undefined || transaction.identities.findUserStatus(userId) !== 'active') {
                return Object.freeze({ status: 'unavailable' as const });
            }

            const userSecurityEpoch = transaction.identities.findUserSecurityEpoch(userId);

            if (!Number.isSafeInteger(userSecurityEpoch) || (userSecurityEpoch as number) < 0) {
                return Object.freeze({ status: 'unavailable' as const });
            }

            return Object.freeze({ status: 'resolved' as const, userId, userSecurityEpoch: userSecurityEpoch as number });
        });
    }
}

const readVerifiedEvidence = (value: unknown): VerifiedAuthenticationEvidence | undefined => {
    if (value === null || typeof value !== 'object') {
        return undefined;
    }

    const candidate = value as Record<string, unknown>;

    if (
        typeof candidate.issuer !== 'string' ||
        candidate.issuer.length === 0 ||
        typeof candidate.subject !== 'string' ||
        candidate.subject.length === 0 ||
        !Number.isSafeInteger(candidate.timestampPrecisionMs) ||
        (candidate.timestampPrecisionMs as number) < 1
    ) {
        return undefined;
    }

    const proof = AuthenticationProofV1Schema.safeParse(candidate.proof);

    if (!proof.success) {
        return undefined;
    }

    return Object.freeze({
        issuer: candidate.issuer,
        subject: candidate.subject,
        proof: Object.freeze(proof.data),
        timestampPrecisionMs: candidate.timestampPrecisionMs as number,
    });
};
