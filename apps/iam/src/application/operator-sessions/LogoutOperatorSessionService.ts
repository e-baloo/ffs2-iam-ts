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
import type { ClockPort } from '../ports/ClockPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type {
    OperatorSessionAuditContext,
    OperatorSessionAuditEventFactoryPort,
    OperatorSessionLogoutDenialReason,
} from '../ports/OperatorSessionAuditEventFactoryPort';
import type { AuthenticateOperatorAccessTokenService } from './AuthenticateOperatorAccessTokenService';

export type LogoutOperatorSessionCommand = {
    /** Existing operator access token; never included in the result or audit. */
    readonly accessToken: string;
    readonly auditContext: OperatorSessionAuditContext;
};

export type LogoutOperatorSessionResult =
    | Readonly<{ status: 'logged-out' }>
    | Readonly<{ status: 'denied'; reasonCode: OperatorSessionLogoutDenialReason; auditPersisted: boolean }>;

/**
 * Authenticated single-session logout of a global operator session. It deliberately does not require an active
 * operator binding: a demoted or suspended-binding operator can still end their own session. A User that is no
 * longer active or whose epoch moved on is not authenticated (the session is already dead). Internal; no HTTP.
 */
export class LogoutOperatorSessionService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly authenticator: Pick<AuthenticateOperatorAccessTokenService, 'execute'>,
        private readonly clock: ClockPort,
        private readonly auditEvents: OperatorSessionAuditEventFactoryPort
    ) {}

    async execute(command: LogoutOperatorSessionCommand): Promise<LogoutOperatorSessionResult> {
        validateAuditContext(command?.auditContext);

        if (typeof command.accessToken !== 'string' || command.accessToken.length === 0) {
            return this.deny(command.auditContext, 'invalid-command');
        }

        const authentication = await this.authenticator.execute({ accessToken: command.accessToken });

        if (authentication.status !== 'authenticated') {
            return this.deny(command.auditContext, 'session-not-found');
        }

        const principal = authentication.principal;
        const context = Object.freeze({
            ...command.auditContext,
            actor: Object.freeze({ kind: 'platform-operator' as const, id: principal.userId }),
        });
        const completion = executeAuditedCommand<IamTransactionPort, true>(this.unitOfWork, transaction => {
            const nowMs = this.readNowSeconds() * 1_000;
            const session = transaction.operatorSessions.findOperatorSession(principal.sessionId);

            if (session === undefined) {
                throw this.denied(context, nowMs, 'session-not-found', principal.userId);
            }

            const current =
                session.userId === principal.userId &&
                session.userSecurityEpoch === principal.userSecurityEpoch &&
                session.revokedAtMs === null &&
                session.createdAtMs <= nowMs &&
                session.absoluteExpiresAtMs > nowMs &&
                session.idleExpiresAtMs > nowMs &&
                principal.accessTokenExpiresAtMs > nowMs &&
                principal.accessTokenExpiresAtMs <= Math.min(session.absoluteExpiresAtMs, session.idleExpiresAtMs) &&
                transaction.identities.findUserStatus(principal.userId) === 'active' &&
                transaction.identities.findUserSecurityEpoch(principal.userId) === principal.userSecurityEpoch;

            if (!current || transaction.operatorSessions.revokeOperatorSession(principal.sessionId, nowMs).status !== 'revoked') {
                throw this.denied(context, nowMs, 'session-not-active', principal.userId);
            }

            return {
                value: true,
                auditEvent: this.auditEvents.operatorSessionLoggedOut({
                    userId: principal.userId,
                    occurredAtMs: nowMs,
                    context,
                }),
            };
        });

        return completion.status === 'denied'
            ? Object.freeze({
                  status: 'denied',
                  reasonCode: completion.reasonCode as OperatorSessionLogoutDenialReason,
                  auditPersisted: completion.auditPersisted,
              })
            : Object.freeze({ status: 'logged-out' });
    }

    private deny(
        context: OperatorSessionAuditContext,
        reasonCode: 'session-not-found' | 'invalid-command'
    ): LogoutOperatorSessionResult {
        const result = executeAuditedCommand<IamTransactionPort, never>(this.unitOfWork, () => {
            throw this.denied(context, this.readNowSeconds() * 1_000, reasonCode);
        });

        return Object.freeze({
            status: 'denied',
            reasonCode: reasonCode,
            auditPersisted: result.status === 'denied' && result.auditPersisted,
        });
    }

    private denied(
        context: OperatorSessionAuditContext,
        occurredAtMs: number,
        reasonCode: OperatorSessionLogoutDenialReason,
        userId?: string
    ) {
        return new IamCommandDenied(
            reasonCode,
            this.auditEvents.operatorSessionLogoutDenied({
                occurredAtMs,
                context,
                reasonCode,
                ...(userId === undefined ? {} : { userId }),
            })
        );
    }

    private readNowSeconds(): number {
        const nowSeconds = this.clock.now();

        if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
            throw new RangeError('Operator session logout clock value is invalid.');
        }

        return nowSeconds;
    }
}

const validateAuditContext = (context: OperatorSessionAuditContext | undefined): void => {
    if (
        context === undefined ||
        typeof context.origin !== 'string' ||
        context.origin.length === 0 ||
        (context.actor !== undefined && (context.actor.kind.length === 0 || context.actor.id.length === 0)) ||
        (context.correlationId !== undefined && context.correlationId.length === 0)
    ) {
        throw new TypeError('Operator session logout command is invalid.');
    }
};
