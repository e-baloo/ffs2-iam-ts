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

import { createSessionDeadlinePlan, parseUnixTimestampSeconds } from '../../domain/durations';
import { parseUuidV7 } from '../../types/UuidV7';
import { resolveGlobalOperatorDurationProfile } from '../configuration/DurationConfiguration';
import type { AuditEvent } from '../ports/AuditOutboxPort';
import type { AuditFailureLoggerPort } from '../ports/AuditFailureLoggerPort';
import type { ClockPort } from '../ports/ClockPort';
import type { DurationParserPort } from '../ports/DurationParserPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { OperatorAccessTokenClaims, OperatorAccessTokenPort } from '../ports/OperatorAccessTokenPort';
import type {
    OperatorSessionAuditContext,
    OperatorSessionAuditEventFactoryPort,
} from '../ports/OperatorSessionAuditEventFactoryPort';
import type { OperatorSessionRecord } from '../ports/OperatorSessionRepositoryPort';
import type { RefreshCredentialPort } from '../ports/RefreshCredentialPort';

export type RefreshOperatorSessionCommand = {
    /** Presented opaque cookie value. It is hashed before lookup and never persisted or logged. */
    readonly refreshCredential: string;
    readonly auditContext: OperatorSessionAuditContext;
};

export type RefreshOperatorSessionResult =
    | Readonly<{
          status: 'rotated';
          value: Readonly<{
              sessionId: string;
              userId: string;
              accessToken: string;
              accessTokenExpiresAtMs: number;
              refreshCredential: string;
              refreshCredentialExpiresAtMs: number;
          }>;
      }>
    | Readonly<{ status: 'denied'; reasonCode: 'refresh-credential-unavailable'; auditPersisted?: boolean }>;

/**
 * Single-use refresh-family rotation for a global operator session, with the global operator duration profile
 * (there is no customer to resolve). It signs the replacement access token before consuming the credential, then
 * atomically rechecks session, User, epoch, operator binding and token window while rotating. A recognized replay
 * revokes only its own family and session and commits the denial event atomically. Configuration or signing
 * failures propagate (unavailability), unlike a denial. Not an HTTP endpoint.
 */
export class RefreshOperatorSessionService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: OperatorSessionAuditEventFactoryPort,
        private readonly credentials: RefreshCredentialPort,
        private readonly failureLogger: AuditFailureLoggerPort,
        private readonly accessTokens: OperatorAccessTokenPort,
        private readonly durationParser: DurationParserPort
    ) {}

    async execute(command: RefreshOperatorSessionCommand): Promise<RefreshOperatorSessionResult> {
        if (
            typeof command?.refreshCredential !== 'string' ||
            command.refreshCredential.length === 0 ||
            typeof command.auditContext?.origin !== 'string' ||
            command.auditContext.origin.length === 0 ||
            (command.auditContext.actor !== undefined &&
                (command.auditContext.actor.kind.length === 0 || command.auditContext.actor.id.length === 0)) ||
            (command.auditContext.correlationId !== undefined && command.auditContext.correlationId.length === 0)
        ) {
            throw new TypeError('Operator session refresh command is invalid.');
        }

        const referenceSeconds = this.readNowSeconds();
        // The same plan as session creation; the rotation then clamps both lifetimes to the stored deadlines.
        const plan = createSessionDeadlinePlan(
            parseUnixTimestampSeconds(referenceSeconds),
            resolveGlobalOperatorDurationProfile(this.durationParser, parseUnixTimestampSeconds(referenceSeconds))
        );
        const jwtLifetimeMs = (plan.jwtExpiresAt - referenceSeconds) * 1_000;
        const refreshLifetimeMs = (plan.refreshExpiresAt - referenceSeconds) * 1_000;
        const currentCredentialDigest = this.credentials.digest(command.refreshCredential);
        let candidate: OperatorSessionRecord | undefined;

        try {
            candidate = this.unitOfWork.runInTransaction(transaction =>
                transaction.operatorSessions.findOperatorRefreshCredentialSession({
                    credentialDigest: currentCredentialDigest,
                    nowMs: this.readNowSeconds() * 1_000,
                })
            );
        } catch {
            this.safeLogStoreUnavailable();
            return DENIED;
        }

        let accessToken: string | undefined;
        let accessTokenIssuedAtMs = 0;
        let accessTokenExpiresAtMs = 0;

        if (candidate !== undefined) {
            const issuedAtSeconds = this.readNowSeconds();
            const expiresAtSeconds = Math.floor(
                Math.min(issuedAtSeconds * 1_000 + jwtLifetimeMs, issuedAtSeconds * 1_000 + candidate.idleTimeoutMs, candidate.absoluteExpiresAtMs) / 1_000
            );
            const claims = createClaims(candidate, issuedAtSeconds, expiresAtSeconds);

            if (claims !== undefined && expiresAtSeconds > issuedAtSeconds) {
                accessToken = await this.accessTokens.issueOperatorAccessToken(claims);

                if (typeof accessToken !== 'string' || accessToken.length === 0 || accessToken.length > 16_384) {
                    throw new TypeError('IAM operator access-token signer returned an invalid token.');
                }

                accessTokenIssuedAtMs = issuedAtSeconds * 1_000;
                accessTokenExpiresAtMs = expiresAtSeconds * 1_000;
            }
        }

        const nextCredential = this.credentials.issue();
        let replayAppendAttempted = false;

        try {
            return this.unitOfWork.runInTransaction(transaction => {
                // Sampled after BEGIN IMMEDIATE so the serialized transaction has its own current time.
                const nowMs = this.readNowSeconds() * 1_000;
                const outcome = transaction.operatorSessions.rotateOperatorRefreshCredential({
                    currentCredentialDigest,
                    nextCredentialDigest: nextCredential.digest,
                    nowMs,
                    credentialLifetimeMs: refreshLifetimeMs,
                    accessTokenIssuedAtMs,
                    accessTokenExpiresAtMs,
                });

                if (outcome.status === 'replay-detected') {
                    const replayEvent: AuditEvent = this.auditEvents.operatorRefreshCredentialReplayDetected({
                        userId: outcome.userId,
                        occurredAtMs: nowMs,
                        context: command.auditContext,
                    });
                    replayAppendAttempted = true;
                    transaction.auditOutbox.append(replayEvent);

                    return Object.freeze({ status: 'denied', reasonCode: 'refresh-credential-unavailable', auditPersisted: true });
                }

                if (outcome.status === 'credential-unavailable') {
                    return DENIED;
                }

                if (accessToken === undefined || accessTokenExpiresAtMs <= nowMs) {
                    throw new Error('Operator refresh rotation completed without a live signed access token.');
                }

                return Object.freeze({
                    status: 'rotated',
                    value: Object.freeze({
                        sessionId: outcome.session.sessionId,
                        userId: outcome.session.userId,
                        accessToken,
                        accessTokenExpiresAtMs,
                        refreshCredential: nextCredential.value,
                        refreshCredentialExpiresAtMs: outcome.credentialExpiresAtMs,
                    }),
                });
            });
        } catch {
            this.safeLogStoreUnavailable();

            return Object.freeze({
                status: 'denied',
                reasonCode: 'refresh-credential-unavailable',
                ...(replayAppendAttempted ? { auditPersisted: false } : {}),
            });
        }
    }

    private readNowSeconds(): number {
        const nowSeconds = this.clock.now();

        if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
            throw new RangeError('Operator session refresh clock value is invalid.');
        }

        return nowSeconds;
    }

    private safeLogStoreUnavailable(): void {
        try {
            this.failureLogger.log({ failureCode: 'local-state-store-unavailable', operation: 'operator-session-refresh' });
        } catch {
            // Best-effort console diagnostics must never turn a denial into success.
        }
    }
}

const DENIED: RefreshOperatorSessionResult = Object.freeze({ status: 'denied', reasonCode: 'refresh-credential-unavailable' });

const createClaims = (
    session: OperatorSessionRecord,
    issuedAtSeconds: number,
    expiresAtSeconds: number
): OperatorAccessTokenClaims | undefined => {
    try {
        return Object.freeze({
            userId: session.userId,
            sessionId: parseUuidV7(session.sessionId),
            userSecurityEpoch: session.userSecurityEpoch,
            issuedAtSeconds: parseUnixTimestampSeconds(issuedAtSeconds),
            notBeforeSeconds: parseUnixTimestampSeconds(issuedAtSeconds),
            expiresAtSeconds: parseUnixTimestampSeconds(expiresAtSeconds),
        });
    } catch {
        return undefined;
    }
};
