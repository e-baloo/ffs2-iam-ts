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

import { createTenantKey, type TenantKey } from '../../domain/organization';
import { createTenantMembership } from '../../domain/memberships';
import { parseCustomerId, parseTenantId } from '../../domain/identifiers';
import { executeAuditedCommand, IamCommandDenied } from '../commands/executeAuditedCommand';
import type { ClockPort } from '../ports/ClockPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { MembershipAuditContext, MembershipAuditEventFactoryPort } from '../ports/MembershipAuditEventFactoryPort';

export interface CreateTenantMembershipCommand {
    readonly userId: string;
    readonly customerId: string;
    readonly tenantId: string;
    readonly auditContext: MembershipAuditContext;
}

/**
 * Internal tenant-membership provisioning slice. It is not exposed over HTTP
 * and does not authenticate or authorize the caller/operator.
 */
export class CreateTenantMembershipService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: MembershipAuditEventFactoryPort
    ) {}

    execute(command: CreateTenantMembershipCommand) {
        if (
            command.userId.length === 0 ||
            command.auditContext.origin.length === 0 ||
            (command.auditContext.actor !== undefined &&
                (command.auditContext.actor.kind.length === 0 || command.auditContext.actor.id.length === 0)) ||
            (command.auditContext.correlationId !== undefined && command.auditContext.correlationId.length === 0)
        ) {
            throw new TypeError('Tenant membership command is invalid.');
        }

        const customerId = parseCustomerId(command.customerId);
        const tenantId = parseTenantId(command.tenantId);
        const key: TenantKey = createTenantKey(customerId, tenantId);
        const occurredAtMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(occurredAtMs) || occurredAtMs < 0) {
            throw new RangeError('Tenant membership clock value is invalid.');
        }

        const auditInput = Object.freeze({
            userId: command.userId,
            customerId,
            tenantId,
            occurredAtMs,
            context: command.auditContext,
        });

        return executeAuditedCommand(this.unitOfWork, transaction => {
            if (transaction.identities.findUserStatus(command.userId) !== 'active') {
                throw new IamCommandDenied(
                    'user-unavailable',
                    this.auditEvents.tenantMembershipDenied({ ...auditInput, reasonCode: 'user-unavailable' })
                );
            }

            if (transaction.memberships.findCustomerStatus(customerId) !== 'active') {
                throw new IamCommandDenied(
                    'customer-unavailable',
                    this.auditEvents.tenantMembershipDenied({ ...auditInput, reasonCode: 'customer-unavailable' })
                );
            }

            const customerMembership = transaction.memberships.findCustomerMembership(command.userId, customerId);

            if (customerMembership?.status !== 'active') {
                throw new IamCommandDenied(
                    'customer-membership-unavailable',
                    this.auditEvents.tenantMembershipDenied({
                        ...auditInput,
                        reasonCode: 'customer-membership-unavailable',
                    })
                );
            }

            if (transaction.memberships.findTenantStatus(key) !== 'active') {
                throw new IamCommandDenied(
                    'tenant-unavailable',
                    this.auditEvents.tenantMembershipDenied({ ...auditInput, reasonCode: 'tenant-unavailable' })
                );
            }

            if (transaction.memberships.findTenantMembership(command.userId, key) !== undefined) {
                throw new IamCommandDenied(
                    'tenant-membership-already-exists',
                    this.auditEvents.tenantMembershipDenied({
                        ...auditInput,
                        reasonCode: 'tenant-membership-already-exists',
                    })
                );
            }

            const membership = createTenantMembership(command.userId, key);
            transaction.memberships.createTenantMembership(membership, occurredAtMs);

            return {
                value: membership,
                auditEvent: this.auditEvents.tenantMembershipCreated({ ...auditInput, membership }),
            };
        });
    }
}
