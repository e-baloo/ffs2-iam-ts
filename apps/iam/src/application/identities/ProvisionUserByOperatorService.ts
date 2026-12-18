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

import {
    denialContext,
    gateRoleManagementOperator,
    operatorContext,
    readNowMs,
    readOperatorCommandOrigin,
    type OperatorCommandOrigin,
} from '../authorization/RoleManagementSupport';
import { executeAuditedCommand, IamCommandDenied } from '../commands/executeAuditedCommand';
import type { ClockPort } from '../ports/ClockPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type {
    UserIdentityAuditEventFactoryPort,
    UserIdentityProvisioningDenialReason,
} from '../ports/UserIdentityAuditEventFactoryPort';
import type { UuidV7Port } from '../ports/UuidV7Port';
import { UuidV7Schema } from '../../types/UuidV7';

export type ProvisionUserByOperatorCommand = Readonly<{
    /** Exact issuer of the provider that authenticates this person; must be one of the configured trusted issuers. */
    issuer: string;
    /** Exact `sub` the provider uses for this person. The operator enters it: IAM does not verify it with the provider here. */
    subject: string;
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    authenticatedOperator: unknown;
    /** `http` when called by an operator route (audit origin); anything else is recorded as `internal`. */
    origin?: OperatorCommandOrigin;
}>;

const MAX_SUBJECT_LENGTH = 255;

/**
 * Creates an active IAM User with its exact `(issuer, sub)` identity, for an active platform operator with strictly
 * fresh (`PT5M`) proof re-derived inside the transaction (ADR-086). IAM chooses the User id (UUIDv7), the issuer must
 * be a configured trusted one, and a duplicate identity is refused, never treated as a retry. Creating the User grants
 * nothing: a login still needs a membership, an approved connection and an assurance policy for the customer.
 */
export class ProvisionUserByOperatorService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly uuidV7: UuidV7Port,
        private readonly auditEvents: UserIdentityAuditEventFactoryPort,
        private readonly trustedIssuers: readonly string[],
        private readonly clockUncertaintyMs: number
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Provider clock uncertainty must be a non-negative safe integer.');
        }

        if (trustedIssuers.length === 0 || trustedIssuers.some(issuer => issuer.length === 0)) {
            throw new RangeError('At least one non-empty trusted issuer is required.');
        }
    }

    execute(command: ProvisionUserByOperatorCommand) {
        const occurredAtMs = readNowMs(this.clock.now(), 'User provisioning');
        const origin = readOperatorCommandOrigin(command?.origin);

        return executeAuditedCommand(this.unitOfWork, transaction => {
            const gate = gateRoleManagementOperator(
                transaction,
                command?.authenticatedOperator,
                occurredAtMs,
                this.clockUncertaintyMs
            );
            const deny = (reasonCode: UserIdentityProvisioningDenialReason): never => {
                throw new IamCommandDenied(
                    reasonCode,
                    this.auditEvents.userIdentityProvisioningDenied({
                        occurredAtMs,
                        context: denialContext(gate, origin),
                        reasonCode,
                    })
                );
            };

            if (gate.operatorUserId === undefined) {
                return deny('actor-not-authorized');
            }

            if (!this.isTrustedIssuer(command.issuer) || !isExactSubject(command.subject)) {
                return deny('invalid-command');
            }

            if (transaction.identities.findUserIdByExternalIdentity(command.issuer, command.subject) !== undefined) {
                return deny('external-identity-already-bound');
            }

            const userId = this.uuidV7.generate();

            if (!UuidV7Schema.safeParse(userId).success || transaction.identities.findUserStatus(userId) !== undefined) {
                return deny('user-id-already-exists');
            }

            transaction.identities.createUser(userId, 'active', occurredAtMs);
            transaction.identities.bindExternalIdentity({ issuer: command.issuer, subject: command.subject, userId }, occurredAtMs);

            return {
                value: Object.freeze({ userId }),
                auditEvent: this.auditEvents.userIdentityProvisioned({
                    userId,
                    occurredAtMs,
                    context: operatorContext(gate.operatorUserId, origin),
                }),
            };
        });
    }

    private isTrustedIssuer(issuer: unknown): boolean {
        return typeof issuer === 'string' && this.trustedIssuers.includes(issuer);
    }
}

const isExactSubject = (value: unknown): value is string =>
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= MAX_SUBJECT_LENGTH &&
    value.trim() === value &&
    !value.includes('\0');
