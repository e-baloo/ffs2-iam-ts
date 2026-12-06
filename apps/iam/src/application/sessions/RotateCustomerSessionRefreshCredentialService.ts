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

export interface RotateCustomerSessionRefreshCredentialCommand {
    /** Presented opaque cookie value. It is hashed before lookup and never persisted or logged. */
    readonly refreshCredential: string;
    /** Resolved refresh lifetime; absolute session expiry remains the hard ceiling. */
    readonly refreshLifetimeMs: number;
    readonly auditContext: CustomerSessionAuditContext;
}

export type RotateCustomerSessionRefreshCredentialResult =
    | Readonly<{
          status: 'rotated';
          value: Readonly<{
              sessionId: string;
              userId: string;
              customerId: string;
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
 * Internal refresh-family rotation. A recognized replay revokes only its
 * family/session and commits the denial event atomically; it is not an HTTP
 * endpoint and does not issue an access token.
 */
export class RotateCustomerSessionRefreshCredentialService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: CustomerSessionAuditEventFactoryPort,
        private readonly credentials: RefreshCredentialPort,
        private readonly failureLogger: AuditFailureLoggerPort
    ) {}

    execute(command: RotateCustomerSessionRefreshCredentialCommand): RotateCustomerSessionRefreshCredentialResult {
        if (
            command.refreshCredential.length === 0 ||
            !Number.isSafeInteger(command.refreshLifetimeMs) ||
            command.refreshLifetimeMs < 1 ||
            command.auditContext.origin.length === 0 ||
            (command.auditContext.actor !== undefined &&
                (command.auditContext.actor.kind.length === 0 || command.auditContext.actor.id.length === 0)) ||
            (command.auditContext.correlationId !== undefined && command.auditContext.correlationId.length === 0)
        ) {
            throw new TypeError('Customer session refresh command is invalid.');
        }

        const currentCredentialDigest = this.credentials.digest(command.refreshCredential);
        const nextCredential = this.credentials.issue();
        let replayAuditAppendAttempted = false;
        let replayEvent: AuditEvent | undefined;

        try {
            return this.unitOfWork.runInTransaction(transaction => {
                // Sample after BEGIN IMMEDIATE so the serialized transaction has its own current time.
                const nowMs = this.clock.now() * 1_000;

                if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
                    throw new RangeError('Customer session refresh clock value is invalid.');
                }

                const outcome = transaction.sessions.rotateCustomerRefreshCredential({
                    currentCredentialDigest,
                    nextCredentialDigest: nextCredential.digest,
                    nowMs,
                    credentialLifetimeMs: command.refreshLifetimeMs,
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

                return Object.freeze({
                    status: 'rotated',
                    value: Object.freeze({
                        sessionId: outcome.session.sessionId,
                        userId: outcome.session.userId,
                        customerId: outcome.session.customerId,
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
