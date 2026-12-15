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

import { executeAuditedCommand, IamCommandDenied } from '../commands/executeAuditedCommand';
import type { AuthenticateCustomerAccessTokenService } from '../authentication/AuthenticateCustomerAccessTokenService';
import type { ClockPort } from '../ports/ClockPort';
import type {
    CustomerSessionAuditContext,
    CustomerSessionAuditEventFactoryPort,
} from '../ports/CustomerSessionAuditEventFactoryPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';

export interface LogoutCustomerSessionCommand {
    /** Existing IAM access token; never included in the result or audit. */
    readonly accessToken: string;
    readonly auditContext: CustomerSessionAuditContext;
}

export type LogoutCustomerSessionResult =
    | Readonly<{ status: 'logged-out' }>
    | Readonly<{
          status: 'denied';
          reasonCode: 'session-not-found' | 'session-not-active' | 'invalid-command';
          auditPersisted: boolean;
      }>;

/** Authenticated, single-session logout for internal callers; no HTTP or cookie transport is provided. */
export class LogoutCustomerSessionService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly authenticator: AuthenticateCustomerAccessTokenService,
        private readonly clock: ClockPort,
        private readonly auditEvents: CustomerSessionAuditEventFactoryPort
    ) {}

    async execute(command: LogoutCustomerSessionCommand): Promise<LogoutCustomerSessionResult> {
        validateAuditContext(command.auditContext);

        if (typeof command.accessToken !== 'string' || command.accessToken.length === 0) {
            return this.deny(command.auditContext, 'invalid-command');
        }

        const authentication = await this.authenticator.execute({ accessToken: command.accessToken });

        if (authentication.status !== 'authenticated') {
            return this.deny(command.auditContext, 'session-not-found');
        }

        const principal = authentication.principal;
        const auditContext = Object.freeze({
            ...command.auditContext,
            actor: Object.freeze({ kind: 'user' as const, id: principal.userId }),
        });
        const completion = executeAuditedCommand<IamTransactionPort, true>(this.unitOfWork, transaction => {
            const nowMs = this.readNowSeconds() * 1_000;

            if (!Number.isSafeInteger(nowMs)) {
                throw new RangeError('Customer session logout clock value is invalid.');
            }

            const session = transaction.sessions.findCustomerSession(principal.sessionId);

            if (session === undefined) {
                throw this.deniedError(auditContext, nowMs, 'session-not-found', principal.userId, principal.customerId);
            }

            const current =
                session.sessionId === principal.sessionId &&
                session.userId === principal.userId &&
                session.customerId === principal.customerId &&
                session.userSecurityEpoch === principal.userSecurityEpoch &&
                session.revokedAtMs === null &&
                session.createdAtMs <= nowMs &&
                session.absoluteExpiresAtMs > nowMs &&
                session.idleExpiresAtMs > nowMs &&
                principal.accessTokenExpiresAtMs > nowMs &&
                principal.accessTokenExpiresAtMs <= Math.min(session.absoluteExpiresAtMs, session.idleExpiresAtMs) &&
                session.authenticationEvidence !== null &&
                transaction.identities.findUserStatus(principal.userId) === 'active' &&
                transaction.identities.findUserSecurityEpoch(principal.userId) === principal.userSecurityEpoch &&
                transaction.memberships.findCustomerMembership(principal.userId, principal.customerId)?.status ===
                    'active' &&
                transaction.memberships.findCustomerStatus(principal.customerId) === 'active';

            if (!current) {
                throw this.deniedError(auditContext, nowMs, 'session-not-active', principal.userId, principal.customerId);
            }

            const outcome = transaction.sessions.revokeCustomerSession(principal.sessionId, nowMs);

            if (outcome.status !== 'revoked') {
                throw this.deniedError(auditContext, nowMs, 'session-not-active', principal.userId, principal.customerId);
            }

            return {
                value: true,
                auditEvent: this.auditEvents.customerSessionLoggedOut({
                    userId: principal.userId,
                    customerId: principal.customerId,
                    occurredAtMs: nowMs,
                    context: auditContext,
                }),
            };
        });

        if (completion.status === 'denied') {
            return Object.freeze({
                status: 'denied',
                reasonCode: completion.reasonCode as 'session-not-found' | 'session-not-active' | 'invalid-command',
                auditPersisted: completion.auditPersisted,
            });
        }

        return Object.freeze({ status: 'logged-out' });
    }

    private deny(
        context: CustomerSessionAuditContext,
        reasonCode: 'session-not-found' | 'invalid-command'
    ): LogoutCustomerSessionResult {
        const result = executeAuditedCommand<IamTransactionPort, never>(this.unitOfWork, () => {
            const occurredAtMs = this.readNowSeconds() * 1_000;

            if (!Number.isSafeInteger(occurredAtMs)) {
                throw new RangeError('Customer session logout clock value is invalid.');
            }

            throw this.deniedError(context, occurredAtMs, reasonCode);
        });

        return Object.freeze({
            status: 'denied',
            reasonCode:
                result.status === 'denied'
                    ? (result.reasonCode as 'session-not-found' | 'session-not-active' | 'invalid-command')
                    : reasonCode,
            auditPersisted: result.status === 'denied' && result.auditPersisted,
        });
    }

    private deniedError(
        context: CustomerSessionAuditContext,
        occurredAtMs: number,
        reasonCode: 'session-not-found' | 'session-not-active' | 'invalid-command',
        userId?: string,
        customerId?: string
    ) {
        return new IamCommandDenied(
            reasonCode,
            this.auditEvents.customerSessionLogoutDenied({
                occurredAtMs,
                context,
                ...(userId === undefined ? {} : { userId }),
                ...(customerId === undefined ? {} : { customerId }),
                reasonCode,
            })
        );
    }

    private readNowSeconds(): number {
        const nowSeconds = this.clock.now();

        if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
            throw new RangeError('Customer session logout clock value is invalid.');
        }

        return nowSeconds;
    }
}

const validateAuditContext = (context: CustomerSessionAuditContext): void => {
    if (
        context.origin.length === 0 ||
        (context.actor !== undefined && (context.actor.kind.length === 0 || context.actor.id.length === 0)) ||
        (context.correlationId !== undefined && context.correlationId.length === 0)
    ) {
        throw new TypeError('Customer session logout command is invalid.');
    }
};
