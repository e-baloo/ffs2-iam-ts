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
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type {
    CustomerSessionAuditContext,
    CustomerSessionAuditEventFactoryPort,
} from '../ports/CustomerSessionAuditEventFactoryPort';
import type { UuidV7Port } from '../ports/UuidV7Port';
import type { RefreshCredentialPort } from '../ports/RefreshCredentialPort';
import { AuthenticationProofV1Schema } from '../authentication/AuthenticationProof';
import type { VerifiedAuthenticationEvidence } from '../authentication/AuthenticationEvidencePort';
import { parseCustomerId } from '../../domain/identifiers';
import { createCustomerSessionAndRefreshFamilyInTransaction } from './CreateCustomerSessionAndRefreshFamilyInTransaction';

export interface CreateCustomerSessionCommand {
    readonly sessionId: string;
    readonly userId: string;
    readonly customerId: string;
    readonly idleTimeoutMs: number;
    /** Resolved refresh lifetime; repository caps every credential at session absolute expiry. */
    readonly refreshLifetimeMs: number;
    /** Absolute deadline is resolved before the transaction and is never rebased here. */
    readonly absoluteExpiresAtMs: number;
    readonly authenticationConnectionId: string;
    /** Expected output of AuthenticationEvidencePort; never derive this from browser-provided claims. */
    readonly verifiedAuthenticationEvidence: VerifiedAuthenticationEvidence;
    readonly auditContext: CustomerSessionAuditContext;
}

/**
 * Internal application slice for creating a customer session and its initial
 * opaque refresh family with already-resolved deadlines. The evidence must be
 * the output of AuthenticationEvidencePort; this service checks its shape and its
 * exact issuer/subject mapping, but does not validate OIDC state/nonce or
 * independently verify the provider signature. It does not authenticate or
 * authorize its caller, verify the upstream provider signature, select a
 * customer, or issue an access token. The supplied connection ID is checked
 * against current customer eligibility before it is persisted for later switches.
 */
export class CreateCustomerSessionService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: CustomerSessionAuditEventFactoryPort,
        private readonly uuidV7: UuidV7Port,
        private readonly refreshCredentials: RefreshCredentialPort
    ) {}

    execute(command: CreateCustomerSessionCommand) {
        if (
            command.sessionId.length === 0 ||
            command.userId.length === 0 ||
            command.customerId.length === 0 ||
            command.authenticationConnectionId.length === 0 ||
            command.authenticationConnectionId.length > 128 ||
            command.authenticationConnectionId !== command.authenticationConnectionId.trim() ||
            !Number.isSafeInteger(command.idleTimeoutMs) ||
            command.idleTimeoutMs < 1 ||
            !Number.isSafeInteger(command.refreshLifetimeMs) ||
            command.refreshLifetimeMs < 1 ||
            !Number.isSafeInteger(command.absoluteExpiresAtMs) ||
            command.absoluteExpiresAtMs < 0 ||
            !isVerifiedEvidence(command.verifiedAuthenticationEvidence) ||
            command.auditContext.origin.length === 0 ||
            (command.auditContext.actor !== undefined &&
                (command.auditContext.actor.kind.length === 0 || command.auditContext.actor.id.length === 0)) ||
            (command.auditContext.correlationId !== undefined && command.auditContext.correlationId.length === 0)
        ) {
            throw new TypeError('Customer session creation command is invalid.');
        }

        const customerId = parseCustomerId(command.customerId);
        const verifiedEvidence = command.verifiedAuthenticationEvidence;
        const sessionAuthenticationEvidence = Object.freeze({
            proof: Object.freeze(AuthenticationProofV1Schema.parse(verifiedEvidence.proof)),
            timestampPrecisionMs: verifiedEvidence.timestampPrecisionMs,
        });
        const familyId = this.uuidV7.generate();
        const initialCredential = this.refreshCredentials.issue();

        return executeAuditedCommand(this.unitOfWork, transaction => {
            const occurredAtMs = this.clock.now() * 1_000;

            if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
                throw new RangeError('Customer session creation clock value is invalid.');
            }

            const auditInput = Object.freeze({
                userId: command.userId,
                customerId,
                occurredAtMs,
                context: command.auditContext,
            });

            if (command.absoluteExpiresAtMs <= occurredAtMs) {
                throw new IamCommandDenied(
                    'resolved-session-deadline-expired',
                    this.auditEvents.customerSessionCreationDenied({
                        ...auditInput,
                        reasonCode: 'resolved-session-deadline-expired',
                    })
                );
            }

            if (
                transaction.identities.findUserIdByExternalIdentity(verifiedEvidence.issuer, verifiedEvidence.subject) !==
                command.userId
            ) {
                throw new IamCommandDenied(
                    'customer-session-creation-unavailable',
                    this.auditEvents.customerSessionCreationDenied({
                        ...auditInput,
                        reasonCode: 'customer-session-creation-unavailable',
                    })
                );
            }

            if (
                !transaction.customerSelection.isEligibleCustomer({
                    userId: command.userId,
                    issuer: verifiedEvidence.issuer,
                    subject: verifiedEvidence.subject,
                    connectionId: command.authenticationConnectionId,
                    assuranceProfile: 'webauthn_uv_v1',
                    customerId,
                })
            ) {
                throw new IamCommandDenied(
                    'customer-session-creation-unavailable',
                    this.auditEvents.customerSessionCreationDenied({
                        ...auditInput,
                        reasonCode: 'customer-session-creation-unavailable',
                    })
                );
            }

            const sessionCreation = createCustomerSessionAndRefreshFamilyInTransaction(transaction, {
                session: {
                    sessionId: command.sessionId,
                    userId: command.userId,
                    customerId,
                    createdAtMs: occurredAtMs,
                    idleTimeoutMs: command.idleTimeoutMs,
                    absoluteExpiresAtMs: command.absoluteExpiresAtMs,
                    authenticationConnectionId: command.authenticationConnectionId,
                    authenticationEvidence: sessionAuthenticationEvidence,
                },
                refreshFamily: {
                    familyId,
                    initialCredentialDigest: initialCredential.digest,
                    credentialLifetimeMs: command.refreshLifetimeMs,
                },
            });

            if (sessionCreation.status !== 'created') {
                throw new IamCommandDenied(
                    'customer-session-creation-unavailable',
                    this.auditEvents.customerSessionCreationDenied({
                        ...auditInput,
                        reasonCode: 'customer-session-creation-unavailable',
                    })
                );
            }

            return {
                value: Object.freeze({
                    sessionId: command.sessionId,
                    refreshCredential: initialCredential.value,
                    refreshCredentialExpiresAtMs: sessionCreation.refreshCredentialExpiresAtMs,
                }),
                auditEvent: this.auditEvents.customerSessionCreated(auditInput),
            };
        });
    }
}

const isVerifiedEvidence = (value: VerifiedAuthenticationEvidence): boolean => {
    if (
        value === null ||
        typeof value !== 'object' ||
        typeof value.issuer !== 'string' ||
        value.issuer.length === 0 ||
        typeof value.subject !== 'string' ||
        value.subject.length === 0 ||
        !Number.isSafeInteger(value.timestampPrecisionMs) ||
        value.timestampPrecisionMs < 1
    ) {
        return false;
    }

    return AuthenticationProofV1Schema.safeParse(value.proof).success;
};
