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
import { AuthenticationProofV1Schema, isAuthenticationProofFreshAt } from '../authentication/AuthenticationProof';
import type { VerifiedAuthenticationEvidence } from '../authentication/AuthenticationEvidencePort';
import { resolveGlobalOperatorDurationProfile } from '../configuration/DurationConfiguration';
import { executeAuditedCommand, IamCommandDenied } from '../commands/executeAuditedCommand';
import type { ClockPort } from '../ports/ClockPort';
import type { DurationParserPort } from '../ports/DurationParserPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { OperatorAccessTokenPort } from '../ports/OperatorAccessTokenPort';
import type {
    OperatorSessionAuditContext,
    OperatorSessionAuditEventFactoryPort,
    OperatorSessionCreationDenialReason,
} from '../ports/OperatorSessionAuditEventFactoryPort';
import type { RefreshCredentialPort } from '../ports/RefreshCredentialPort';
import type { UuidV7Port } from '../ports/UuidV7Port';

export type CreateOperatorSessionCommand = {
    /** The User the trusted login resolved; it must be the exact owner of the evidence's issuer/subject mapping. */
    readonly userId: string;
    /** Output of AuthenticationEvidencePort; never derived from browser-provided claims. */
    readonly verifiedAuthenticationEvidence: VerifiedAuthenticationEvidence;
    /** The trusted server-side operator OIDC connection that authenticated this operator. */
    readonly authenticationConnectionId: string;
    readonly auditContext: OperatorSessionAuditContext;
};

export type CreateOperatorSessionResult =
    | Readonly<{
          status: 'created';
          value: Readonly<{
              sessionId: string;
              userId: string;
              accessToken: string;
              accessTokenExpiresAtMs: number;
              /** Opaque value for the trusted transport's HttpOnly cookie; never log or return it in a body. */
              refreshCredential: string;
              refreshCredentialExpiresAtMs: number;
          }>;
      }>
    | Readonly<{ status: 'denied'; reasonCode: OperatorSessionCreationDenialReason; auditPersisted: boolean }>;

type Preflight = Readonly<{ userSecurityEpoch: number }>;

/**
 * Internal creation of a global platform-operator session, its first refresh family and its first access token.
 * Durations come from the global operator profile (no customer, no customer port). The caller is the future
 * operator login: this service neither performs OIDC nor trusts request data. It requires a User that owns the
 * verified issuer/subject mapping, an active platform-operator binding and strictly fresh (`PT5M`)
 * phishing-resistant proof, and it signs the token before the write transaction, which then rechecks everything
 * (including the User epoch the token carries) and commits the session, the refresh family and the audit atomically.
 */
export class CreateOperatorSessionService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: OperatorSessionAuditEventFactoryPort,
        private readonly uuidV7: UuidV7Port,
        private readonly refreshCredentials: RefreshCredentialPort,
        private readonly accessTokens: OperatorAccessTokenPort,
        private readonly durationParser: DurationParserPort,
        /** Maximum provider-to-IAM clock uncertainty used by the strict proof freshness predicate. */
        private readonly clockUncertaintyMs: number
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Clock uncertainty is invalid.');
        }
    }

    async execute(command: CreateOperatorSessionCommand): Promise<CreateOperatorSessionResult> {
        validateCommand(command);

        const profile = resolveGlobalOperatorDurationProfile(this.durationParser, this.readNowSeconds());
        const preflight = executeAuditedCommand<IamTransactionPort, Preflight>(this.unitOfWork, transaction => {
            const nowMs = this.readNowSeconds() * 1_000;
            const reason = this.findDenialReason(transaction, command, nowMs);

            if (reason !== undefined) {
                throw this.denied(command, nowMs, reason);
            }

            return {
                value: Object.freeze({
                    userSecurityEpoch: transaction.identities.findUserSecurityEpoch(command.userId) as number,
                }),
            };
        });

        if (preflight.status === 'denied') {
            return Object.freeze({
                status: 'denied',
                reasonCode: preflight.reasonCode as OperatorSessionCreationDenialReason,
                auditPersisted: preflight.auditPersisted,
            });
        }

        const sessionId = parseUuidV7(this.uuidV7.generate());
        const tokenIssuedAtSeconds = this.readNowSeconds();
        const tokenDeadlines = createSessionDeadlinePlan(tokenIssuedAtSeconds, profile);
        const accessTokenExpiresAtMs = tokenDeadlines.jwtExpiresAt * 1_000;

        if (!Number.isSafeInteger(accessTokenExpiresAtMs)) {
            throw new RangeError('Resolved operator access-token deadline is invalid.');
        }

        const accessToken = await this.accessTokens.issueOperatorAccessToken({
            userId: command.userId,
            sessionId,
            userSecurityEpoch: preflight.value.userSecurityEpoch,
            issuedAtSeconds: tokenIssuedAtSeconds,
            notBeforeSeconds: tokenIssuedAtSeconds,
            expiresAtSeconds: tokenDeadlines.jwtExpiresAt,
        });

        if (typeof accessToken !== 'string' || accessToken.length === 0 || accessToken.length > 16_384) {
            throw new TypeError('IAM operator access-token signer returned an invalid token.');
        }

        const familyId = parseUuidV7(this.uuidV7.generate());
        const initialCredential = this.refreshCredentials.issue();
        const evidence = Object.freeze({
            proof: Object.freeze(AuthenticationProofV1Schema.parse(command.verifiedAuthenticationEvidence.proof)),
            timestampPrecisionMs: command.verifiedAuthenticationEvidence.timestampPrecisionMs,
        });
        const completion = executeAuditedCommand<IamTransactionPort, number>(this.unitOfWork, transaction => {
            // Sampled after BEGIN IMMEDIATE so every check below uses this serialized transaction's time.
            const nowSeconds = this.readNowSeconds();
            const nowMs = nowSeconds * 1_000;
            const reason = this.findDenialReason(transaction, command, nowMs);

            if (reason !== undefined) {
                throw this.denied(command, nowMs, reason);
            }

            const deadlines = createSessionDeadlinePlan(parseUnixTimestampSeconds(nowSeconds), profile);
            const absoluteExpiresAtMs = deadlines.absoluteExpiresAt * 1_000;
            const idleTimeoutMs = (deadlines.idleExpiresAt - nowSeconds) * 1_000;
            const refreshLifetimeMs = (deadlines.refreshExpiresAt - nowSeconds) * 1_000;

            if (
                !Number.isSafeInteger(absoluteExpiresAtMs) ||
                absoluteExpiresAtMs <= nowMs ||
                idleTimeoutMs < 1 ||
                refreshLifetimeMs < 1 ||
                accessTokenExpiresAtMs <= nowMs ||
                accessTokenExpiresAtMs > Math.min(deadlines.idleExpiresAt, deadlines.absoluteExpiresAt) * 1_000 ||
                // The signed token carries the epoch read before the write; a change in between voids it.
                transaction.identities.findUserSecurityEpoch(command.userId) !== preflight.value.userSecurityEpoch
            ) {
                throw this.denied(command, nowMs, 'operator-session-creation-unavailable');
            }

            if (
                !transaction.operatorSessions.createOperatorSession({
                    sessionId,
                    userId: command.userId,
                    createdAtMs: nowMs,
                    idleTimeoutMs,
                    absoluteExpiresAtMs,
                    authenticationConnectionId: command.authenticationConnectionId,
                    authenticationEvidence: evidence,
                })
            ) {
                throw this.denied(command, nowMs, 'operator-session-creation-unavailable');
            }

            const family = transaction.operatorSessions.createOperatorRefreshFamily({
                familyId,
                sessionId,
                initialCredentialDigest: initialCredential.digest,
                nowMs,
                credentialLifetimeMs: refreshLifetimeMs,
            });

            if (family.status !== 'created') {
                throw this.denied(command, nowMs, 'operator-session-creation-unavailable');
            }

            return {
                value: family.credentialExpiresAtMs,
                auditEvent: this.auditEvents.operatorSessionCreated({
                    userId: command.userId,
                    occurredAtMs: nowMs,
                    context: operatorContext(command),
                }),
            };
        });

        if (completion.status === 'denied') {
            return Object.freeze({
                status: 'denied',
                reasonCode: completion.reasonCode as OperatorSessionCreationDenialReason,
                auditPersisted: completion.auditPersisted,
            });
        }

        return Object.freeze({
            status: 'created',
            value: Object.freeze({
                sessionId,
                userId: command.userId,
                accessToken,
                accessTokenExpiresAtMs,
                refreshCredential: initialCredential.value,
                refreshCredentialExpiresAtMs: completion.value,
            }),
        });
    }

    /** The shared eligibility rule, evaluated in both the preflight and the write transaction. */
    private findDenialReason(
        transaction: IamTransactionPort,
        command: CreateOperatorSessionCommand,
        nowMs: number
    ): OperatorSessionCreationDenialReason | undefined {
        const evidence = command.verifiedAuthenticationEvidence;

        if (
            transaction.identities.findUserIdByExternalIdentity(evidence.issuer, evidence.subject) !== command.userId ||
            transaction.identities.findUserStatus(command.userId) !== 'active' ||
            transaction.platformOperators.findPlatformOperatorStatus(command.userId) !== 'active'
        ) {
            return 'operator-session-creation-unavailable';
        }

        return isAuthenticationProofFreshAt(evidence.proof, nowMs, {
            clockUncertaintyMs: this.clockUncertaintyMs,
            timestampPrecisionMs: evidence.timestampPrecisionMs,
        })
            ? undefined
            : 'authentication-proof-stale';
    }

    private denied(command: CreateOperatorSessionCommand, nowMs: number, reasonCode: OperatorSessionCreationDenialReason) {
        return new IamCommandDenied(
            reasonCode,
            this.auditEvents.operatorSessionCreationDenied({
                userId: command.userId,
                occurredAtMs: nowMs,
                context: command.auditContext,
                reasonCode,
            })
        );
    }

    private readNowSeconds() {
        const nowSeconds = this.clock.now();

        if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
            throw new RangeError('Operator session creation clock value is invalid.');
        }

        return parseUnixTimestampSeconds(nowSeconds);
    }
}

const operatorContext = (command: CreateOperatorSessionCommand): OperatorSessionAuditContext =>
    Object.freeze({ ...command.auditContext, actor: Object.freeze({ kind: 'platform-operator' as const, id: command.userId }) });

const validateCommand = (command: CreateOperatorSessionCommand): void => {
    const evidence = command?.verifiedAuthenticationEvidence;
    const context = command?.auditContext;

    if (
        typeof command?.userId !== 'string' ||
        command.userId.length === 0 ||
        typeof command.authenticationConnectionId !== 'string' ||
        command.authenticationConnectionId.length === 0 ||
        command.authenticationConnectionId.length > 128 ||
        command.authenticationConnectionId !== command.authenticationConnectionId.trim() ||
        evidence === null ||
        typeof evidence !== 'object' ||
        typeof evidence.issuer !== 'string' ||
        evidence.issuer.length === 0 ||
        typeof evidence.subject !== 'string' ||
        evidence.subject.length === 0 ||
        !Number.isSafeInteger(evidence.timestampPrecisionMs) ||
        evidence.timestampPrecisionMs < 1 ||
        !AuthenticationProofV1Schema.safeParse(evidence.proof).success ||
        context === null ||
        typeof context !== 'object' ||
        typeof context.origin !== 'string' ||
        context.origin.length === 0 ||
        (context.actor !== undefined && (context.actor.kind.length === 0 || context.actor.id.length === 0)) ||
        (context.correlationId !== undefined && context.correlationId.length === 0)
    ) {
        throw new TypeError('Operator session creation command is invalid.');
    }
};
