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

import { AuthenticationProofV1Schema, isAuthenticationProofFreshAt } from '../authentication/AuthenticationProof';
import type { VerifiedAuthenticationEvidence } from '../authentication/AuthenticationEvidencePort';
import { executeAuditedCommand, IamCommandDenied } from '../commands/executeAuditedCommand';
import type { ClockPort } from '../ports/ClockPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { PlatformOperatorBootstrapAuditEventFactoryPort } from '../ports/PlatformOperatorBootstrapAuditEventFactoryPort';
import type { UserIdentityAuditEventFactoryPort } from '../ports/UserIdentityAuditEventFactoryPort';
import type { UuidV7Port } from '../ports/UuidV7Port';
import { UuidV7Schema } from '../../types/UuidV7';

export interface BootstrapFirstPlatformOperatorCommand {
    /** Must be produced after the local OIDC flow validates state, PKCE, nonce, signature and Keycloak claims. */
    readonly verifiedAuthenticationEvidence: VerifiedAuthenticationEvidence;
}

/**
 * Internal one-time bootstrap use case. It does not expose an HTTP endpoint,
 * accept a password, or verify a raw ID token. Its only caller must be the
 * controlled local bootstrap flow after the complete OIDC transaction.
 */
export class BootstrapFirstPlatformOperatorService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly uuidV7: UuidV7Port,
        private readonly identityAuditEvents: UserIdentityAuditEventFactoryPort,
        private readonly bootstrapAuditEvents: PlatformOperatorBootstrapAuditEventFactoryPort,
        private readonly clockUncertaintyMs: number
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Provider clock uncertainty must be a non-negative safe integer.');
        }
    }

    execute(command: BootstrapFirstPlatformOperatorCommand) {
        return executeAuditedCommand(this.unitOfWork, transaction => {
            const occurredAtMs = this.clock.now() * 1_000;

            if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
                throw new RangeError('Platform operator bootstrap clock value is invalid.');
            }

            const evidence = readVerifiedEvidence(command?.verifiedAuthenticationEvidence);
            const denialInput = Object.freeze({ occurredAtMs });

            if (evidence === undefined) {
                throw new IamCommandDenied(
                    'bootstrap-prerequisite-unavailable',
                    this.bootstrapAuditEvents.operatorCreationDenied({
                        ...denialInput,
                        reasonCode: 'bootstrap-prerequisite-unavailable',
                    })
                );
            }

            if (
                !isAuthenticationProofFreshAt(evidence.proof, occurredAtMs, {
                    clockUncertaintyMs: this.clockUncertaintyMs,
                    timestampPrecisionMs: evidence.timestampPrecisionMs,
                })
            ) {
                throw new IamCommandDenied(
                    'bootstrap-prerequisite-unavailable',
                    this.bootstrapAuditEvents.operatorCreationDenied({
                        ...denialInput,
                        reasonCode: 'bootstrap-prerequisite-unavailable',
                    })
                );
            }

            if (transaction.platformOperators.findBootstrapCompletion() !== undefined) {
                throw new IamCommandDenied(
                    'bootstrap-already-completed',
                    this.bootstrapAuditEvents.operatorCreationDenied({
                        ...denialInput,
                        reasonCode: 'bootstrap-already-completed',
                    })
                );
            }

            const existingUserId = transaction.identities.findUserIdByExternalIdentity(
                evidence.issuer,
                evidence.subject
            );
            const userId = existingUserId ?? this.uuidV7.generate();

            if (existingUserId === undefined && !UuidV7Schema.safeParse(userId).success) {
                throw new TypeError('Platform operator bootstrap generated an invalid User ID.');
            }

            const userStatus = transaction.identities.findUserStatus(userId);

            if (existingUserId === undefined) {
                if (userStatus !== undefined) {
                    throw new IamCommandDenied(
                        'bootstrap-prerequisite-unavailable',
                        this.bootstrapAuditEvents.operatorCreationDenied({
                            ...denialInput,
                            reasonCode: 'bootstrap-prerequisite-unavailable',
                        })
                    );
                }

                transaction.identities.createUser(userId, 'active', occurredAtMs);
                transaction.identities.bindExternalIdentity(
                    { issuer: evidence.issuer, subject: evidence.subject, userId },
                    occurredAtMs
                );
            } else if (userStatus !== 'active') {
                throw new IamCommandDenied(
                    'bootstrap-prerequisite-unavailable',
                    this.bootstrapAuditEvents.operatorCreationDenied({
                        ...denialInput,
                        reasonCode: 'bootstrap-prerequisite-unavailable',
                    })
                );
            }

            const binding = transaction.platformOperators.createInitialPlatformOperatorBinding(userId, occurredAtMs);

            if (binding.status === 'bootstrap-already-completed') {
                throw new IamCommandDenied(
                    'bootstrap-already-completed',
                    this.bootstrapAuditEvents.operatorCreationDenied({
                        ...denialInput,
                        reasonCode: 'bootstrap-already-completed',
                    })
                );
            }

            if (binding.status !== 'created') {
                const reasonCode = binding.status;
                throw new IamCommandDenied(
                    reasonCode,
                    this.bootstrapAuditEvents.operatorRoleAssignmentDenied({
                        ...denialInput,
                        userId,
                        reasonCode,
                    })
                );
            }

            const auditEvents = [
                ...(existingUserId === undefined
                    ? [
                          this.identityAuditEvents.userIdentityProvisioned({
                              userId,
                              occurredAtMs,
                              context: {
                                  origin: 'local-bootstrap',
                                  actor: { kind: 'system', id: 'iam-bootstrap' },
                              },
                          }),
                      ]
                    : []),
                this.bootstrapAuditEvents.operatorCreated({ occurredAtMs, userId }),
                this.bootstrapAuditEvents.operatorRoleAssigned({ occurredAtMs, userId }),
            ];

            return {
                value: Object.freeze({ userId }),
                auditEvents: Object.freeze(auditEvents),
            };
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
