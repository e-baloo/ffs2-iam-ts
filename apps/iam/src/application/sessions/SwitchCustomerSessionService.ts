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

import { parseCustomerId } from '../../domain/identifiers';
import { createSessionDeadlinePlan } from '../../domain/durations';
import { isAuthenticationProofFreshAt } from '../authentication/AuthenticationProof';
import type { AuthenticateCustomerAccessTokenService } from '../authentication/AuthenticateCustomerAccessTokenService';
import { executeAuditedCommand, IamCommandDenied } from '../commands/executeAuditedCommand';
import { resolveCustomerSessionDurationProfile } from '../configuration/DurationConfiguration';
import type { ClockPort } from '../ports/ClockPort';
import type { CustomerAccessTokenPort } from '../ports/CustomerAccessTokenPort';
import type { CustomerConfigPort } from '../ports/CustomerConfigPort';
import type { CustomerSessionAuditContext, CustomerSessionAuditEventFactoryPort } from '../ports/CustomerSessionAuditEventFactoryPort';
import type { DurationParserPort } from '../ports/DurationParserPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { RefreshCredentialPort } from '../ports/RefreshCredentialPort';
import type { UuidV7Port } from '../ports/UuidV7Port';
import { parseUuidV7 } from '../../types/UuidV7';
import { createCustomerSessionAndRefreshFamilyInTransaction } from './CreateCustomerSessionAndRefreshFamilyInTransaction';

const SWITCH_ASSURANCE_PROFILE = 'webauthn_uv_v1' as const;

export interface SwitchCustomerSessionCommand {
    /** Existing IAM access token; never included in the result or audit. */
    readonly accessToken: string;
    readonly targetCustomerId: string;
    readonly auditContext: CustomerSessionAuditContext;
}

export type SwitchCustomerSessionResult =
    | Readonly<{
          status: 'switched';
          value: Readonly<{
              accessToken: string;
              accessTokenExpiresAtMs: number;
              sessionId: string;
              refreshCredential: string;
              refreshCredentialExpiresAtMs: number;
          }>;
      }>
    | Readonly<{ status: 'unchanged' }>
    | Readonly<{ status: 'denied'; reasonCode: string; auditPersisted: boolean }>;

type SwitchCompletion = Extract<SwitchCustomerSessionResult, { status: 'switched' }>['value'];

/**
 * Authenticates an existing customer session, then atomically advances the User
 * epoch, revokes prior sessions/families and creates a target-bound replacement.
 * This is an internal application service; it has no HTTP transport or browser-cookie behavior.
 */
export class SwitchCustomerSessionService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly authenticator: AuthenticateCustomerAccessTokenService,
        private readonly accessTokens: CustomerAccessTokenPort,
        private readonly refreshCredentials: RefreshCredentialPort,
        private readonly config: CustomerConfigPort,
        private readonly durationParser: DurationParserPort,
        private readonly clock: ClockPort,
        private readonly uuidV7: UuidV7Port,
        private readonly auditEvents: CustomerSessionAuditEventFactoryPort,
        private readonly trustedConnectionId: string,
        private readonly trustedIssuer: string,
        private readonly clockUncertaintyMs: number
    ) {
        if (
            trustedConnectionId.length === 0 ||
            trustedConnectionId.length > 128 ||
            trustedConnectionId !== trustedConnectionId.trim() ||
            trustedIssuer.length === 0 ||
            !Number.isSafeInteger(clockUncertaintyMs) ||
            clockUncertaintyMs < 0
        ) {
            throw new TypeError('Trusted authentication connection and clock settings are invalid.');
        }
    }

    async execute(command: SwitchCustomerSessionCommand): Promise<SwitchCustomerSessionResult> {
        validateAuditContext(command.auditContext);

        const targetCustomerId = parseTargetCustomerId(command.targetCustomerId);

        if (
            typeof command.accessToken !== 'string' ||
            command.accessToken.length === 0 ||
            targetCustomerId === undefined
        ) {
            return this.deny(command.auditContext, undefined, 'invalid-command');
        }

        const authentication = await this.authenticator.execute({ accessToken: command.accessToken });

        if (authentication.status !== 'authenticated') {
            return this.deny(command.auditContext, undefined, 'session-not-found');
        }

        const principal = authentication.principal;

        if (targetCustomerId === principal.customerId) {
            const noOp = executeAuditedCommand<IamTransactionPort, true>(this.unitOfWork, transaction => {
                const nowMs = this.readNowSeconds() * 1_000;

                if (!Number.isSafeInteger(nowMs)) {
                    throw new RangeError('Customer switch clock value is invalid.');
                }

                const session = transaction.sessions.findCustomerSession(principal.sessionId);
                const currentEpoch = transaction.identities.findUserSecurityEpoch(principal.userId);
                const current =
                    session !== undefined &&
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
                    currentEpoch === principal.userSecurityEpoch &&
                    transaction.memberships.findCustomerMembership(principal.userId, principal.customerId)?.status ===
                        'active' &&
                    transaction.memberships.findCustomerStatus(principal.customerId) === 'active';

                if (!current) {
                    throw this.deniedError(
                        command.auditContext,
                        principal.userId,
                        nowMs,
                        'session-not-found'
                    );
                }

                return { value: true };
            });

            if (noOp.status === 'denied') {
                return Object.freeze({
                    status: 'denied',
                    reasonCode: noOp.reasonCode,
                    auditPersisted: noOp.auditPersisted,
                });
            }

            return Object.freeze({ status: 'unchanged' });
        }

        const profileReference = this.readNowSeconds();
        const durationProfile = await resolveCustomerSessionDurationProfile(
            this.config,
            this.durationParser,
            targetCustomerId,
            profileReference
        );
        const sessionId = parseUuidV7(this.uuidV7.generate());
        const tokenIssuedAtSeconds = this.readNowSeconds();
        const plannedDeadlines = createSessionDeadlinePlan(tokenIssuedAtSeconds, durationProfile);
        const accessTokenExpiresAtMs = plannedDeadlines.jwtExpiresAt * 1_000;

        if (!Number.isSafeInteger(accessTokenExpiresAtMs)) {
            throw new RangeError('Resolved customer session deadline is invalid.');
        }

        const nextSecurityEpoch = principal.userSecurityEpoch + 1;

        if (!Number.isSafeInteger(nextSecurityEpoch)) {
            throw new RangeError('User security epoch cannot be advanced safely.');
        }

        const accessToken = await this.accessTokens.issueCustomerAccessToken({
            userId: principal.userId,
            sessionId,
            customerId: targetCustomerId,
            userSecurityEpoch: nextSecurityEpoch,
            issuedAtSeconds: tokenIssuedAtSeconds,
            notBeforeSeconds: tokenIssuedAtSeconds,
            expiresAtSeconds: plannedDeadlines.jwtExpiresAt,
        });

        if (typeof accessToken !== 'string' || accessToken.length === 0 || accessToken.length > 16_384) {
            throw new TypeError('IAM access-token signer returned an invalid token.');
        }

        const familyId = parseUuidV7(this.uuidV7.generate());
        const initialRefreshCredential = this.refreshCredentials.issue();
        const actorAuditContext = Object.freeze({
            ...command.auditContext,
            actor: Object.freeze({ kind: 'user' as const, id: principal.userId }),
        });

        const completion = executeAuditedCommand<IamTransactionPort, SwitchCompletion>(
            this.unitOfWork,
            transaction => {
                const nowSeconds = this.readNowSeconds();
                const nowMs = nowSeconds * 1_000;

                if (!Number.isSafeInteger(nowMs)) {
                    throw new RangeError('Customer switch clock value is invalid.');
                }

                const session = transaction.sessions.findCustomerSession(principal.sessionId);
                const currentEpoch = transaction.identities.findUserSecurityEpoch(principal.userId);
                const sessionIsCurrent =
                    session !== undefined &&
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
                    currentEpoch === principal.userSecurityEpoch;

                if (!sessionIsCurrent || session === undefined || session.authenticationEvidence === null) {
                    throw this.deniedError(command.auditContext, principal.userId, nowMs, 'session-not-found');
                }

                if (
                    session.authenticationConnectionId === null ||
                    session.authenticationConnectionId !== this.trustedConnectionId
                ) {
                    throw this.deniedError(
                        command.auditContext,
                        principal.userId,
                        nowMs,
                        'target-customer-unavailable'
                    );
                }

                if (
                    transaction.memberships.findCustomerMembership(principal.userId, principal.customerId)?.status !==
                        'active' ||
                    transaction.memberships.findCustomerStatus(principal.customerId) !== 'active'
                ) {
                    throw this.deniedError(command.auditContext, principal.userId, nowMs, 'session-not-found');
                }

                if (transaction.memberships.findCustomerStatus(targetCustomerId) !== 'active') {
                    throw this.deniedError(
                        command.auditContext,
                        principal.userId,
                        nowMs,
                        'target-customer-unavailable'
                    );
                }

                if (
                    transaction.memberships.findCustomerMembership(principal.userId, targetCustomerId)?.status !==
                    'active'
                ) {
                    throw this.deniedError(command.auditContext, principal.userId, nowMs, 'membership-unavailable');
                }

                if (
                    !isAuthenticationProofFreshAt(session.authenticationEvidence.proof, nowMs, {
                        clockUncertaintyMs: this.clockUncertaintyMs,
                        timestampPrecisionMs: session.authenticationEvidence.timestampPrecisionMs,
                    }) ||
                    !transaction.customerSelection.isEligibleCustomerForSession({
                        userId: principal.userId,
                        connectionId: session.authenticationConnectionId,
                        issuer: this.trustedIssuer,
                        assuranceProfile: SWITCH_ASSURANCE_PROFILE,
                        customerId: targetCustomerId,
                    })
                ) {
                    throw this.deniedError(
                        command.auditContext,
                        principal.userId,
                        nowMs,
                        'target-customer-unavailable'
                    );
                }

                const advancedEpoch = transaction.identities.advanceUserSecurityEpoch(
                    principal.userId,
                    principal.userSecurityEpoch,
                    nowMs
                );

                if (advancedEpoch !== nextSecurityEpoch) {
                    throw this.deniedError(command.auditContext, principal.userId, nowMs, 'session-not-found');
                }

                transaction.sessions.revokePriorCustomerSessionsForUser(
                    principal.userId,
                    principal.userSecurityEpoch,
                    nowMs
                );

                const deadlines = createSessionDeadlinePlan(nowSeconds, durationProfile);
                const finalJwtExpiresAtMs = deadlines.jwtExpiresAt * 1_000;
                const finalAbsoluteExpiresAtMs = deadlines.absoluteExpiresAt * 1_000;
                const idleTimeoutMs = (deadlines.idleExpiresAt - nowSeconds) * 1_000;
                const refreshLifetimeMs = (deadlines.refreshExpiresAt - nowSeconds) * 1_000;

                if (
                    !Number.isSafeInteger(finalJwtExpiresAtMs) ||
                    !Number.isSafeInteger(finalAbsoluteExpiresAtMs) ||
                    !Number.isSafeInteger(idleTimeoutMs) ||
                    idleTimeoutMs < 1 ||
                    !Number.isSafeInteger(refreshLifetimeMs) ||
                    refreshLifetimeMs < 1 ||
                    tokenIssuedAtSeconds > nowSeconds ||
                    accessTokenExpiresAtMs <= nowMs ||
                    accessTokenExpiresAtMs > finalJwtExpiresAtMs
                ) {
                    throw this.deniedError(
                        command.auditContext,
                        principal.userId,
                        nowMs,
                        'target-customer-unavailable'
                    );
                }

                const creation = createCustomerSessionAndRefreshFamilyInTransaction(transaction, {
                    session: {
                        sessionId,
                        userId: principal.userId,
                        customerId: targetCustomerId,
                        createdAtMs: nowMs,
                        idleTimeoutMs,
                        absoluteExpiresAtMs: finalAbsoluteExpiresAtMs,
                        authenticationConnectionId: session.authenticationConnectionId,
                        authenticationEvidence: session.authenticationEvidence,
                    },
                    refreshFamily: {
                        familyId,
                        initialCredentialDigest: initialRefreshCredential.digest,
                        credentialLifetimeMs: refreshLifetimeMs,
                    },
                });

                if (creation.status !== 'created') {
                    throw this.deniedError(
                        command.auditContext,
                        principal.userId,
                        nowMs,
                        'target-customer-unavailable'
                    );
                }

                return {
                    value: Object.freeze({
                        accessToken,
                        accessTokenExpiresAtMs,
                        sessionId,
                        refreshCredential: initialRefreshCredential.value,
                        refreshCredentialExpiresAtMs: creation.refreshCredentialExpiresAtMs,
                    }),
                    auditEvents: [
                        this.auditEvents.customerSessionCreated({
                            userId: principal.userId,
                            customerId: targetCustomerId,
                            occurredAtMs: nowMs,
                            context: actorAuditContext,
                        }),
                        this.auditEvents.customerSessionSwitched({
                            userId: principal.userId,
                            previousCustomerId: principal.customerId,
                            targetCustomerId,
                            occurredAtMs: nowMs,
                            context: actorAuditContext,
                        }),
                    ],
                };
            }
        );

        if (completion.status === 'denied') {
            return Object.freeze({
                status: 'denied',
                reasonCode: completion.reasonCode,
                auditPersisted: completion.auditPersisted,
            });
        }

        return Object.freeze({ status: 'switched', value: completion.value });
    }

    private deny(
        context: CustomerSessionAuditContext,
        userId: string | undefined,
        reasonCode: 'session-not-found' | 'target-customer-unavailable' | 'membership-unavailable' | 'invalid-command'
    ) {
        const result = executeAuditedCommand<IamTransactionPort, never>(this.unitOfWork, transaction => {
            const nowMs = this.readNowSeconds() * 1_000;

            if (!Number.isSafeInteger(nowMs)) {
                throw new RangeError('Customer switch clock value is invalid.');
            }

            throw this.deniedError(context, userId, nowMs, reasonCode);
        });

        return Object.freeze({
            status: 'denied' as const,
            reasonCode: result.status === 'denied' ? result.reasonCode : reasonCode,
            auditPersisted: result.status === 'denied' && result.auditPersisted,
        });
    }

    private deniedError(
        context: CustomerSessionAuditContext,
        userId: string | undefined,
        occurredAtMs: number,
        reasonCode: 'session-not-found' | 'target-customer-unavailable' | 'membership-unavailable' | 'invalid-command'
    ) {
        return new IamCommandDenied(
            reasonCode,
            this.auditEvents.customerSessionSwitchDenied({
                occurredAtMs,
                context,
                ...(userId === undefined ? {} : { userId }),
                reasonCode,
            })
        );
    }

    private readNowSeconds() {
        const nowSeconds = this.clock.now();

        if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
            throw new RangeError('Customer switch clock value is invalid.');
        }

        return nowSeconds;
    }
}

const parseTargetCustomerId = (value: string): ReturnType<typeof parseCustomerId> | undefined => {
    try {
        return parseCustomerId(value);
    } catch {
        return undefined;
    }
};

const validateAuditContext = (context: CustomerSessionAuditContext): void => {
    if (
        context.origin.length === 0 ||
        (context.actor !== undefined && (context.actor.kind.length === 0 || context.actor.id.length === 0)) ||
        (context.correlationId !== undefined && context.correlationId.length === 0)
    ) {
        throw new TypeError('Customer switch command is invalid.');
    }
};
