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

import type { PlatformOperatorBootstrapAuditEventFactoryPort } from '../../../application/ports/PlatformOperatorBootstrapAuditEventFactoryPort';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';

const BOOTSTRAP_ACTOR = Object.freeze({ kind: 'system' as const, id: 'iam-bootstrap' });
const BOOTSTRAP_ORIGIN = 'local-bootstrap' as const;
const PLATFORM_SCOPE = Object.freeze({ kind: 'platform' as const });

/** Fixed local-bootstrap actor and redacted event mapping for first-operator provisioning. */
export class CatalogPlatformOperatorBootstrapAuditEventFactoryAdapter
    implements PlatformOperatorBootstrapAuditEventFactoryPort
{
    constructor(private readonly uuidV7: UuidV7Port) {}

    operatorCreated(input: Parameters<PlatformOperatorBootstrapAuditEventFactoryPort['operatorCreated']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'iam.bootstrap.operator_created',
            reasonCode: 'completed',
            origin: BOOTSTRAP_ORIGIN,
            actor: BOOTSTRAP_ACTOR,
            ...(input.userId === undefined ? {} : { subject: { type: 'user', id: input.userId } }),
            scope: PLATFORM_SCOPE,
        });
    }

    operatorCreationDenied(
        input: Parameters<PlatformOperatorBootstrapAuditEventFactoryPort['operatorCreationDenied']>[0]
    ) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'iam.bootstrap.operator_creation_denied',
            reasonCode: input.reasonCode,
            origin: BOOTSTRAP_ORIGIN,
            actor: BOOTSTRAP_ACTOR,
            scope: PLATFORM_SCOPE,
        });
    }

    operatorRoleAssigned(
        input: Parameters<PlatformOperatorBootstrapAuditEventFactoryPort['operatorRoleAssigned']>[0]
    ) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'iam.bootstrap.operator_role_assigned',
            reasonCode: 'completed',
            origin: BOOTSTRAP_ORIGIN,
            actor: BOOTSTRAP_ACTOR,
            subject: { type: 'user', id: input.userId },
            scope: PLATFORM_SCOPE,
        });
    }

    operatorRoleAssignmentDenied(
        input: Parameters<PlatformOperatorBootstrapAuditEventFactoryPort['operatorRoleAssignmentDenied']>[0]
    ) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'iam.bootstrap.operator_role_assignment_denied',
            reasonCode: input.reasonCode,
            origin: BOOTSTRAP_ORIGIN,
            actor: BOOTSTRAP_ACTOR,
            ...(input.userId === undefined ? {} : { subject: { type: 'user', id: input.userId } }),
            scope: PLATFORM_SCOPE,
        });
    }
}
