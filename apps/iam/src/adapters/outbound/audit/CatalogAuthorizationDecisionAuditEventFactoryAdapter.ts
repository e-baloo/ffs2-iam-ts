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
    AuthorizationDecisionAuditEventFactoryPort,
    AuthorizationDecisionDenialAuditInput,
} from '../../../application/ports/AuthorizationDecisionAuditEventFactoryPort';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';

/** Creates only the approved, redacted policy-refusal event of an authenticated principal. */
export class CatalogAuthorizationDecisionAuditEventFactoryAdapter implements AuthorizationDecisionAuditEventFactoryPort {
    constructor(private readonly uuidV7: UuidV7Port) {}

    decisionDenied(input: AuthorizationDecisionDenialAuditInput) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authorization.decision_denied',
            reasonCode: input.reasonCode,
            origin: input.origin,
            actor: { kind: input.principal.kind, id: input.principal.id },
            scope: { customerId: input.customerId },
            permissionId: input.permissionId,
        });
    }
}
