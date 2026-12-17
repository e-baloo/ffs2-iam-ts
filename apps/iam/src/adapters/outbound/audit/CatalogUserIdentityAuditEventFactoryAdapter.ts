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

import type { UserIdentityAuditEventFactoryPort } from '../../../application/ports/UserIdentityAuditEventFactoryPort';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';

/** Maps User/identity provisioning outcomes to the approved redacted audit catalog. */
export class CatalogUserIdentityAuditEventFactoryAdapter implements UserIdentityAuditEventFactoryPort {
    constructor(private readonly uuidV7: UuidV7Port) {}

    userSuspended(input: Parameters<UserIdentityAuditEventFactoryPort['userSuspended']>[0]) {
        return this.statusEvent('user.identity.suspended', input.reasonCode ?? 'completed', input);
    }

    userReactivated(input: Parameters<UserIdentityAuditEventFactoryPort['userReactivated']>[0]) {
        return this.statusEvent('user.identity.reactivated', 'completed', input);
    }

    userStatusChangeDenied(input: Parameters<UserIdentityAuditEventFactoryPort['userStatusChangeDenied']>[0]) {
        return this.statusEvent('user.identity.status_change_denied', input.reasonCode, input);
    }

    private statusEvent(
        action: string,
        reasonCode: string,
        input: Readonly<{
            userId?: string;
            occurredAtMs: number;
            context: Parameters<UserIdentityAuditEventFactoryPort['userSuspended']>[0]['context'];
        }>
    ) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action,
            reasonCode,
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            ...(input.userId === undefined ? {} : { subject: { type: 'user', id: input.userId } }),
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    userIdentityProvisioned(input: Parameters<UserIdentityAuditEventFactoryPort['userIdentityProvisioned']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'user.identity.provisioned',
            reasonCode: 'completed',
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            subject: { type: 'user', id: input.userId },
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    userIdentityProvisioningDenied(
        input: Parameters<UserIdentityAuditEventFactoryPort['userIdentityProvisioningDenied']>[0]
    ) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'user.identity.provision_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }
}
