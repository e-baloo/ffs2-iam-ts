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

import type { AuditEvent } from '../ports/AuditOutboxPort';
import type { AuditFailureLoggerPort } from '../ports/AuditFailureLoggerPort';
import type { ClockPort } from '../ports/ClockPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { CustomerSessionAuditContext, CustomerSessionAuditEventFactoryPort } from '../ports/CustomerSessionAuditEventFactoryPort';
import type { RefreshCredentialPort } from '../ports/RefreshCredentialPort';
import type { CustomerAccessTokenClaims, CustomerAccessTokenPort } from '../ports/CustomerAccessTokenPort';
import type { CustomerSessionRecord } from '../ports/SessionRepositoryPort';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseUuidV7 } from '../../types/UuidV7';

export type RotateCustomerSessionRefreshCredentialCommand = {
    /** Presented opaque cookie value. It is hashed before lookup and never persisted or logged. */
    readonly refreshCredential: string;
    /** Resolved refresh lifetime; absolute session expiry remains the hard ceiling. */
    readonly refreshLifetimeMs: number;
    /** Resolved JWT lifetime; the session's absolute deadline and its idle timeout from this refresh are hard ceilings. */
    readonly jwtLifetimeMs: number;
    readonly auditContext: CustomerSessionAuditContext;
};

export type RotateCustomerSessionRefreshCredentialResult =
    | Readonly<{
          status: 'rotated';
          value: Readonly<{
               sessionId: string;
               userId: string;
               customerId: string;
               accessToken: string;
               accessTokenExpiresAtMs: number;
               refreshCredential: string;
               refreshCredentialExpiresAtMs: number;
          }>;
      }>
    | Readonly<{
          status: 'denied';
          reasonCode: 'refresh-credential-unavailable';
          auditPersisted?: boolean;
      }>;

/**
 * Internal refresh-family rotation. It signs a replacement access token
 * before consuming refresh, then atomically rechecks session state and rotates
 * the refresh family. A recognized replay still revokes only its family and
 * session and commits the denial event atomically. This is not an HTTP endpoint.
 */
export class RotateCustomerSessionRefreshCredentialService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: CustomerSessionAuditEventFactoryPort,
        private readonly credentials: RefreshCredentialPort,
        private readonly failureLogger: AuditFailureLoggerPort,
        /** Null or unset means no secure runtime signing key is configured; active refresh fails closed. */
        private readonly accessTokens?: CustomerAccessTokenPort | null
    ) {}

    async execute(
        command: RotateCustomerSessionRefreshCredentialCommand
    ): Promise<RotateCustomerSessionRefreshCredentialResult> {
        if (
            command.refreshCredential.length === 0 ||
            !Number.isSafeInteger(command.refreshLifetimeMs) ||
            command.refreshLifetimeMs < 1 ||
            !Number.isSafeInteger(command.jwtLifetimeMs) ||
            command.jwtLifetimeMs < 1 ||
            command.jwtLifetimeMs > 60 * 60 * 1_000 ||
            command.jwtLifetimeMs % 1_000 !== 0 ||
            command.auditContext.origin.length === 0 ||
            (command.auditContext.actor !== undefined &&
                (command.auditContext.actor.kind.length === 0 || command.auditContext.actor.id.length === 0)) ||
            (command.auditContext.correlationId !== undefined && command.auditContext.correlationId.length === 0)
        ) {
            throw new TypeError('Customer session refresh command is invalid.');
        }

        const currentCredentialDigest = this.credentials.digest(command.refreshCredential);
        let candidateSession: CustomerSessionRecord | undefined;

        try {
            candidateSession = this.unitOfWork.runInTransaction(transaction => {
                const nowMs = this.readNowMs();

                return transaction.sessions.findCustomerRefreshCredentialSession({
                    credentialDigest: currentCredentialDigest,
                    nowMs,
                });
            });
        } catch {
            this.safeLogStoreUnavailable();
            return Object.freeze({ status: 'denied', reasonCode: 'refresh-credential-unavailable' });
        }

        let accessToken: string | undefined;
        let accessTokenExpiresAtMs = 0;
        let accessTokenIssuedAtMs = 0;

        if (candidateSession !== undefined && this.accessTokens != null) {
            const issuedAtSeconds = this.readNowSeconds();
            const nowMs = issuedAtSeconds * 1_000;
            const tokenExpiresAtSeconds = parseUnixTimestampSeconds(
                Math.floor(
                    Math.min(
                        nowMs + command.jwtLifetimeMs,
                        // The rotation itself moves the idle deadline (ADR-104), so the token may reach it.
                        nowMs + candidateSession.idleTimeoutMs,
                        candidateSession.absoluteExpiresAtMs
                    ) / 1_000
                )
            );
            const claims = createRefreshAccessTokenClaims(candidateSession, issuedAtSeconds, tokenExpiresAtSeconds);
            const issuedAtMs = issuedAtSeconds * 1_000;
            const expiresAtMs = tokenExpiresAtSeconds * 1_000;

            if (
                claims !== undefined &&
                tokenExpiresAtSeconds > issuedAtSeconds &&
                Number.isSafeInteger(issuedAtMs) &&
                Number.isSafeInteger(expiresAtMs)
            ) {
                accessToken = await this.accessTokens.issueCustomerAccessToken(claims);

                if (typeof accessToken !== 'string' || accessToken.length === 0 || accessToken.length > 16_384) {
                    throw new TypeError('IAM access-token signer returned an invalid token.');
                }

                accessTokenExpiresAtMs = expiresAtMs;
                accessTokenIssuedAtMs = issuedAtMs;
            }
        }

        const nextCredential = this.credentials.issue();
        let replayAuditAppendAttempted = false;
        let replayEvent: AuditEvent | undefined;

        try {
            return this.unitOfWork.runInTransaction(transaction => {
                // Sample after BEGIN IMMEDIATE so the serialized transaction has its own current time.
                const nowMs = this.readNowMs();

                const outcome = transaction.sessions.rotateCustomerRefreshCredential({
                    currentCredentialDigest,
                    nextCredentialDigest: nextCredential.digest,
                    nowMs,
                    credentialLifetimeMs: command.refreshLifetimeMs,
                    accessTokenIssuedAtMs,
                    accessTokenExpiresAtMs,
                });

                if (outcome.status === 'replay-detected') {
                    replayEvent = this.auditEvents.refreshCredentialReplayDetected({
                        userId: outcome.userId,
                        customerId: outcome.customerId,
                        occurredAtMs: nowMs,
                        context: command.auditContext,
                    });
                    replayAuditAppendAttempted = true;
                    transaction.auditOutbox.append(replayEvent);

                    return Object.freeze({
                        status: 'denied',
                        reasonCode: 'refresh-credential-unavailable',
                        auditPersisted: true,
                    });
                }

                if (outcome.status === 'credential-unavailable') {
                    return Object.freeze({ status: 'denied', reasonCode: 'refresh-credential-unavailable' });
                }

                if (accessToken === undefined || accessTokenExpiresAtMs <= nowMs) {
                    throw new Error('Refresh rotation completed without a live signed access token.');
                }

                return Object.freeze({
                    status: 'rotated',
                    value: Object.freeze({
                        sessionId: outcome.session.sessionId,
                        userId: outcome.session.userId,
                        customerId: outcome.session.customerId,
                        accessToken,
                        accessTokenExpiresAtMs,
                        refreshCredential: nextCredential.value,
                        refreshCredentialExpiresAtMs: outcome.credentialExpiresAtMs,
                    }),
                });
            });
        } catch {
            if (!replayAuditAppendAttempted) {
                this.safeLogStoreUnavailable();
            } else if (replayEvent === undefined) {
                this.safeLogStoreUnavailable();
            }

            return Object.freeze({
                status: 'denied',
                reasonCode: 'refresh-credential-unavailable',
                ...(replayAuditAppendAttempted ? { auditPersisted: false } : {}),
            });
        }
    }

    private readNowSeconds() {
        const nowSeconds = this.clock.now();

        if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
            throw new RangeError('Customer session refresh clock value is invalid.');
        }

        return nowSeconds;
    }

    private readNowMs(): number {
        const nowMs = this.readNowSeconds() * 1_000;

        if (!Number.isSafeInteger(nowMs)) {
            throw new RangeError('Customer session refresh clock value is invalid.');
        }

        return nowMs;
    }

    private safeLogStoreUnavailable(): void {
        try {
            this.failureLogger.log({
                failureCode: 'local-state-store-unavailable',
                operation: 'customer-session-refresh',
            });
        } catch {
            // Best-effort console diagnostics must never turn a denial into success.
        }
    }
}

const createRefreshAccessTokenClaims = (
    session: CustomerSessionRecord,
    issuedAtSeconds: ReturnType<typeof parseUnixTimestampSeconds>,
    expiresAtSeconds: ReturnType<typeof parseUnixTimestampSeconds>
): CustomerAccessTokenClaims | undefined => {
    try {
        return Object.freeze({
            userId: session.userId,
            sessionId: parseUuidV7(session.sessionId),
            customerId: parseCustomerId(session.customerId),
            userSecurityEpoch: session.userSecurityEpoch,
            issuedAtSeconds,
            notBeforeSeconds: issuedAtSeconds,
            expiresAtSeconds,
        });
    } catch {
        return undefined;
    }
};
