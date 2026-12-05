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
import type { ExternalIdentityReference, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type {
    UserIdentityAuditEventFactoryPort,
    UserIdentityProvisioningAuditContext,
} from '../ports/UserIdentityAuditEventFactoryPort';

export interface ProvisionUserIdentityCommand {
    readonly userId: string;
    /** Exact issuer/subject values already verified against an authoritative provider. */
    readonly identity: Omit<ExternalIdentityReference, 'userId'>;
    readonly auditContext: UserIdentityProvisioningAuditContext;
}

/**
 * Internal create-only User/identity provisioner. It does not authenticate or
 * authorize its caller; issuer/subject evidence must be verified upstream.
 * Duplicate attempts are denied, not treated as idempotent retries.
 */
export class ProvisionUserIdentityService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: UserIdentityAuditEventFactoryPort
    ) {}

    execute(command: ProvisionUserIdentityCommand) {
        if (
            command.userId.length === 0 ||
            command.identity.issuer.length === 0 ||
            command.identity.subject.length === 0 ||
            command.auditContext.origin.length === 0 ||
            (command.auditContext.actor !== undefined &&
                (command.auditContext.actor.kind.length === 0 || command.auditContext.actor.id.length === 0)) ||
            (command.auditContext.correlationId !== undefined && command.auditContext.correlationId.length === 0)
        ) {
            throw new TypeError('User identity provisioning command is invalid.');
        }

        const occurredAtMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
            throw new RangeError('User identity provisioning clock value is invalid.');
        }

        const identity: ExternalIdentityReference = Object.freeze({
            issuer: command.identity.issuer,
            subject: command.identity.subject,
            userId: command.userId,
        });
        const auditInput = Object.freeze({
            userId: command.userId,
            occurredAtMs,
            context: command.auditContext,
        });

        return executeAuditedCommand(this.unitOfWork, transaction => {
            if (
                transaction.identities.findUserIdByExternalIdentity(identity.issuer, identity.subject) !== undefined
            ) {
                throw new IamCommandDenied(
                    'external-identity-already-bound',
                    this.auditEvents.userIdentityProvisioningDenied({
                        ...auditInput,
                        reasonCode: 'external-identity-already-bound',
                    })
                );
            }

            if (transaction.identities.findUserStatus(command.userId) !== undefined) {
                throw new IamCommandDenied(
                    'user-id-already-exists',
                    this.auditEvents.userIdentityProvisioningDenied({
                        ...auditInput,
                        reasonCode: 'user-id-already-exists',
                    })
                );
            }

            transaction.identities.createUser(command.userId, 'active', occurredAtMs);
            transaction.identities.bindExternalIdentity(identity, occurredAtMs);

            return {
                value: Object.freeze({ userId: command.userId }),
                auditEvent: this.auditEvents.userIdentityProvisioned(auditInput),
            };
        });
    }
}
