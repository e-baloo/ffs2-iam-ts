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

import type { ClockPort } from '../ports/ClockPort';
import type { CustomerConfigPort } from '../ports/CustomerConfigPort';
import type { CustomerSessionAuditContext } from '../ports/CustomerSessionAuditEventFactoryPort';
import type { DurationParserPort } from '../ports/DurationParserPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { RefreshCredentialPort } from '../ports/RefreshCredentialPort';
import type { CustomerSessionRecord } from '../ports/SessionRepositoryPort';
import {
    resolveCustomerSessionDurationProfile,
    resolveGlobalOperatorDurationProfile,
} from '../configuration/DurationConfiguration';
import { createSessionDeadlinePlan, parseUnixTimestampSeconds } from '../../domain/durations';
import { parseCustomerId } from '../../domain/identifiers';
import type {
    RotateCustomerSessionRefreshCredentialResult,
    RotateCustomerSessionRefreshCredentialService,
} from './RotateCustomerSessionRefreshCredentialService';

export type RefreshCustomerSessionCommand = {
    /** Presented opaque cookie value; hashed before any lookup and never persisted or logged. */
    readonly refreshCredential: string;
    readonly auditContext: CustomerSessionAuditContext;
};

export type RefreshCustomerSessionResult = RotateCustomerSessionRefreshCredentialResult;

/**
 * Resolves the owning customer's JWT/refresh lifetimes, then delegates to the single-use rotation. The rotation
 * needs those lifetimes before it can run, but only the stored credential identifies the customer, so a read-only
 * preflight finds the session first. An unknown, expired or already-rotated credential is still forwarded with the
 * default profile so the rotation alone decides between plain denial and replay detection (family revocation).
 * Configuration or signing failures propagate: callers must treat a throw as unavailability, not as denial.
 */
export class RefreshCustomerSessionService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly rotation: RotateCustomerSessionRefreshCredentialService,
        private readonly credentials: RefreshCredentialPort,
        private readonly config: CustomerConfigPort,
        private readonly durationParser: DurationParserPort,
        private readonly clock: ClockPort
    ) {}

    async execute(command: RefreshCustomerSessionCommand): Promise<RefreshCustomerSessionResult> {
        const referenceSeconds = this.readNowSeconds();
        const candidate = this.findCandidateSession(command.refreshCredential, referenceSeconds * 1_000);
        const profile =
            candidate === undefined
                ? resolveGlobalOperatorDurationProfile(this.durationParser, referenceSeconds)
                : await resolveCustomerSessionDurationProfile(
                      this.config,
                      this.durationParser,
                      parseCustomerId(candidate.customerId),
                      referenceSeconds
                  );
        // Same plan as session creation; the rotation then clamps both lifetimes to the stored session deadlines.
        const plan = createSessionDeadlinePlan(referenceSeconds, profile);

        return this.rotation.execute({
            refreshCredential: command.refreshCredential,
            jwtLifetimeMs: (plan.jwtExpiresAt - referenceSeconds) * 1_000,
            refreshLifetimeMs: (plan.refreshExpiresAt - referenceSeconds) * 1_000,
            auditContext: command.auditContext,
        });
    }

    private findCandidateSession(refreshCredential: string, nowMs: number): CustomerSessionRecord | undefined {
        if (refreshCredential.length === 0) {
            return undefined;
        }

        try {
            const credentialDigest = this.credentials.digest(refreshCredential);

            return this.unitOfWork.runInTransaction(transaction =>
                transaction.sessions.findCustomerRefreshCredentialSession({ credentialDigest, nowMs })
            );
        } catch {
            // The rotation repeats the lookup, logs the unavailable store and denies; nothing to decide here.
            return undefined;
        }
    }

    private readNowSeconds() {
        const nowSeconds = this.clock.now();

        if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
            throw new RangeError('Customer session refresh clock value is invalid.');
        }

        return parseUnixTimestampSeconds(nowSeconds);
    }
}
