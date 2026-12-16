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

import type { PermissionCatalogAuditEventFactoryPort } from '../../../application/ports/PermissionCatalogAuditEventFactoryPort';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';

/** Maps reviewed catalog import/approval outcomes without recording manifest contents. */
export class CatalogPermissionCatalogAuditEventFactoryAdapter implements PermissionCatalogAuditEventFactoryPort {
    constructor(private readonly uuidV7: UuidV7Port) {}

    catalogImported(input: Parameters<PermissionCatalogAuditEventFactoryPort['catalogImported']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authorization.catalog.imported',
            reasonCode: 'completed',
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            subject: { type: 'permission-catalog', id: input.catalogNamespace },
            scope: { kind: 'platform' },
            catalogRevision: input.revision,
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    catalogImportDenied(input: Parameters<PermissionCatalogAuditEventFactoryPort['catalogImportDenied']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authorization.catalog.import_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            ...(input.catalogNamespace === undefined
                ? {}
                : { subject: { type: 'permission-catalog', id: input.catalogNamespace } }),
            ...(input.catalogNamespace === undefined ? {} : { scope: { kind: 'platform' as const } }),
            ...(input.revision === undefined ? {} : { catalogRevision: input.revision }),
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    catalogApproved(input: Parameters<PermissionCatalogAuditEventFactoryPort['catalogApproved']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authorization.catalog.approved',
            reasonCode: 'completed',
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            subject: { type: 'permission-catalog', id: input.catalogNamespace },
            scope: { customerId: input.customerId },
            catalogRevision: input.revision,
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    catalogApprovalDenied(input: Parameters<PermissionCatalogAuditEventFactoryPort['catalogApprovalDenied']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authorization.catalog.approval_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            ...(input.catalogNamespace === undefined
                ? {}
                : { subject: { type: 'permission-catalog', id: input.catalogNamespace } }),
            ...(input.customerId === undefined
                ? {}
                : { scope: { customerId: input.customerId } }),
            ...(input.revision === undefined ? {} : { catalogRevision: input.revision }),
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    catalogRevoked(input: Parameters<PermissionCatalogAuditEventFactoryPort['catalogRevoked']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authorization.catalog.revoked',
            reasonCode: 'completed',
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            subject: { type: 'permission-catalog', id: input.catalogNamespace },
            scope: { customerId: input.customerId },
            catalogRevision: input.revision,
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }

    catalogRevocationDenied(input: Parameters<PermissionCatalogAuditEventFactoryPort['catalogRevocationDenied']>[0]) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action: 'authorization.catalog.revocation_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            ...(input.catalogNamespace === undefined
                ? {}
                : { subject: { type: 'permission-catalog', id: input.catalogNamespace } }),
            ...(input.customerId === undefined ? {} : { scope: { customerId: input.customerId } }),
            ...(input.revision === undefined ? {} : { catalogRevision: input.revision }),
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
            ...(input.context.coordinationId === undefined ? {} : { coordinationId: input.context.coordinationId }),
        });
    }
}
