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

import type { AuditEvent } from '../../../application/ports/AuditOutboxPort';
import {
    isApprovedAuditEvent,
    isAuditOrigin,
    isValidAuthorizationDecisionAuditMetadata,
    isValidMachinePrincipalAuditMetadata,
    isValidOrganizationStatusAuditMetadata,
    isValidPermissionCatalogAuditMetadata,
    isValidAuthenticationConfigurationAuditMetadata,
    isValidPlatformOperatorBindingAuditMetadata,
    isValidRoleManagementAuditMetadata,
    isValidUserStatusAuditMetadata,
} from '../../../application/ports/AuditEventCatalog';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { UuidV7Schema } from '../../../types/UuidV7';

export type CatalogAuditEventInput = Omit<AuditEvent, 'eventId' | 'schemaVersion'> & {
    readonly action: string;
    readonly reasonCode: string;
};

/** Constructs one event only when its origin/action/reason belongs to the approved initial catalog. */
export const createCatalogAuditEvent = (uuidV7: UuidV7Port, input: CatalogAuditEventInput): AuditEvent => {
    if (
        !isAuditOrigin(input.origin) ||
        !isApprovedAuditEvent(input.action, input.reasonCode) ||
        !Number.isSafeInteger(input.occurredAtMs) ||
        input.occurredAtMs < 0 ||
        (input.coordinationId !== undefined && !UuidV7Schema.safeParse(input.coordinationId).success) ||
        !hasValidCustomerSwitchFields(input) ||
        !isValidMachinePrincipalAuditMetadata(input) ||
        !isValidAuthorizationDecisionAuditMetadata(input) ||
        !isValidPermissionCatalogAuditMetadata(input) ||
        !isValidRoleManagementAuditMetadata(input) ||
        !isValidUserStatusAuditMetadata(input) ||
        !isValidPlatformOperatorBindingAuditMetadata(input) ||
        !isValidOrganizationStatusAuditMetadata(input) ||
        !isValidAuthenticationConfigurationAuditMetadata(input)
    ) {
        throw new TypeError('Catalog audit event is invalid.');
    }

    const eventId = uuidV7.generate();

    if (!UuidV7Schema.safeParse(eventId).success) {
        throw new TypeError('Catalog audit event is invalid.');
    }

    return Object.freeze({
        eventId,
        schemaVersion: 1,
        occurredAtMs: input.occurredAtMs,
        action: input.action,
        reasonCode: input.reasonCode,
        origin: input.origin,
        ...(input.actor === undefined
            ? {}
            : { actor: Object.freeze({ kind: input.actor.kind, id: input.actor.id }) }),
        ...(input.subject === undefined
            ? {}
            : { subject: Object.freeze({ type: input.subject.type, id: input.subject.id }) }),
        ...(input.scope === undefined
            ? {}
            : 'kind' in input.scope
              ? { scope: Object.freeze({ kind: input.scope.kind }) }
              : {
                  scope: Object.freeze({
                      customerId: input.scope.customerId,
                      ...(input.scope.tenantId === undefined ? {} : { tenantId: input.scope.tenantId }),
                  }),
                }),
        ...('previousCustomerId' in input ? { previousCustomerId: input.previousCustomerId } : {}),
        ...('targetCustomerId' in input ? { targetCustomerId: input.targetCustomerId } : {}),
        ...('machinePrincipalId' in input ? { machinePrincipalId: input.machinePrincipalId } : {}),
        ...(input.catalogRevision === undefined
            ? {}
            : { catalogRevision: Object.freeze({ ...input.catalogRevision }) }),
        ...(input.resultingStatus === undefined ? {} : { resultingStatus: input.resultingStatus }),
        ...(input.sourceRevision === undefined ? {} : { sourceRevision: input.sourceRevision }),
        ...(input.configurationKind === undefined ? {} : { configurationKind: input.configurationKind }),
        ...(input.configurationStatus === undefined ? {} : { configurationStatus: input.configurationStatus }),
        ...(input.permissionId === undefined ? {} : { permissionId: input.permissionId }),
        ...(input.principalKind === undefined ? {} : { principalKind: input.principalKind }),
        ...(input.principalId === undefined ? {} : { principalId: input.principalId }),
        ...(input.correlationId === undefined ? {} : { correlationId: input.correlationId }),
        ...(input.coordinationId === undefined ? {} : { coordinationId: input.coordinationId }),
    });
};

const hasValidCustomerSwitchFields = (input: CatalogAuditEventInput): boolean => {
    const hasPrevious = input.previousCustomerId !== undefined;
    const hasTarget = input.targetCustomerId !== undefined;

    if (input.action === 'session.customer.switched') {
        return (
            hasPrevious &&
            hasTarget &&
            input.previousCustomerId!.length > 0 &&
            input.targetCustomerId!.length > 0 &&
            input.previousCustomerId !== input.targetCustomerId
        );
    }

    return !hasPrevious && !hasTarget;
};
