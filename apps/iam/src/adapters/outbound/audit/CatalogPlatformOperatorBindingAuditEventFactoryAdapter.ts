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

import type {
    PlatformOperatorBindingAuditEventFactoryPort,
    PlatformOperatorBindingAuditInput,
    PlatformOperatorBindingDenialAuditInput,
} from '../../../application/ports/PlatformOperatorBindingAuditEventFactoryPort';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';

/** Maps platform-operator binding outcomes to the approved redacted audit catalog. */
export class CatalogPlatformOperatorBindingAuditEventFactoryAdapter implements PlatformOperatorBindingAuditEventFactoryPort {
    constructor(private readonly uuidV7: UuidV7Port) {}

    operatorGranted(input: PlatformOperatorBindingAuditInput) {
        return this.event('iam.operator.granted', 'completed', input);
    }

    operatorRevoked(input: PlatformOperatorBindingAuditInput) {
        return this.event('iam.operator.revoked', 'completed', input);
    }

    operatorChangeDenied(input: PlatformOperatorBindingDenialAuditInput) {
        return this.event('iam.operator.change_denied', input.reasonCode, input);
    }

    private event(
        action: string,
        reasonCode: string,
        input: Readonly<{
            userId?: string;
            occurredAtMs: number;
            context: PlatformOperatorBindingAuditInput['context'];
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
}
