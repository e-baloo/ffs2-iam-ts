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

import type { AuthenticationConfigurationAuditEventFactoryPort } from '../../../application/ports/AuthenticationConfigurationAuditEventFactoryPort';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';

/** Maps configuration changes to catalog events carrying only the kind, the target id and the resulting state. */
export class CatalogAuthenticationConfigurationAuditEventFactoryAdapter
    implements AuthenticationConfigurationAuditEventFactoryPort
{
    constructor(private readonly uuidV7: UuidV7Port) {}

    changed(input: Parameters<AuthenticationConfigurationAuditEventFactoryPort['changed']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authentication.configuration_changed',
            reasonCode: 'completed',
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            subject: { type: 'authentication-configuration', id: input.subjectId },
            scope: { customerId: input.customerId },
            configurationKind: input.kind,
            configurationStatus: input.status,
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    changeDenied(input: Parameters<AuthenticationConfigurationAuditEventFactoryPort['changeDenied']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authentication.configuration_change_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            configurationKind: input.kind,
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }
}
