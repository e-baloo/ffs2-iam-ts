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

import type Database from 'better-sqlite3';
import type { AuditEvent, AuditOutboxPort } from '../../../application/ports/AuditOutboxPort';
import {
    isApprovedAuditEvent,
    isAuditOrigin,
    isValidAuthorizationDecisionAuditMetadata,
    isValidMachinePrincipalAuditMetadata,
    isValidAuthenticationConfigurationAuditMetadata,
    isValidOrganizationStatusAuditMetadata,
    isValidPermissionCatalogAuditMetadata,
    isValidRoleManagementAuditMetadata,
} from '../../../application/ports/AuditEventCatalog';
import { UuidV7Schema } from '../../../types/UuidV7';
import { parseCustomerId } from '../../../domain/identifiers';

/** Writes a minimal fixed-shape event pair; the caller must supply the active local transaction. */
export class SqliteAuditOutboxAdapter implements AuditOutboxPort {
    constructor(private readonly connection: Database.Database) {}

    append(event: AuditEvent): void {
        validateAuditEvent(event);

        const snapshot = snapshotAuditEvent(event);
        const customerScope =
            snapshot.scope === undefined || 'kind' in snapshot.scope ? undefined : snapshot.scope;
        const insertAudit = this.connection.prepare(`
            INSERT INTO audit_events (
                event_id, schema_version, occurred_at_ms, action, reason_code, origin,
                actor_kind, actor_id, subject_type, subject_id, customer_id, tenant_id, platform_scope, correlation_id,
                coordination_id, previous_customer_id, target_customer_id, machine_principal_id,
                catalog_version, catalog_manifest_sha256, permission_id, principal_kind, principal_id,
                resulting_status, source_revision, configuration_kind, configuration_status
            ) VALUES (
                @eventId, @schemaVersion, @occurredAtMs, @action, @reasonCode, @origin,
                @actorKind, @actorId, @subjectType, @subjectId, @customerId, @tenantId, @platformScope, @correlationId,
                @coordinationId, @previousCustomerId, @targetCustomerId, @machinePrincipalId,
                @catalogVersion, @catalogManifestSha256, @permissionId, @principalKind, @principalId,
                @resultingStatus, @sourceRevision, @configurationKind, @configurationStatus
            )
        `);
        const insertOutbox = this.connection.prepare(`
            INSERT INTO outbox_events (
                event_id, schema_version, payload_json, next_attempt_at_ms, created_at_ms
            ) VALUES (?, ?, ?, ?, ?)
        `);

        insertAudit.run({
            eventId: snapshot.eventId,
            schemaVersion: snapshot.schemaVersion,
            occurredAtMs: snapshot.occurredAtMs,
            action: snapshot.action,
            reasonCode: snapshot.reasonCode,
            origin: snapshot.origin,
            actorKind: snapshot.actor?.kind ?? null,
            actorId: snapshot.actor?.id ?? null,
            subjectType: snapshot.subject?.type ?? null,
            subjectId: snapshot.subject?.id ?? null,
            customerId: customerScope?.customerId ?? null,
            tenantId: customerScope?.tenantId ?? null,
            platformScope: snapshot.scope !== undefined && 'kind' in snapshot.scope ? 1 : 0,
            correlationId: snapshot.correlationId ?? null,
            coordinationId: snapshot.coordinationId ?? null,
            previousCustomerId: snapshot.previousCustomerId ?? null,
            targetCustomerId: snapshot.targetCustomerId ?? null,
            machinePrincipalId: snapshot.machinePrincipalId ?? null,
            catalogVersion: snapshot.catalogRevision?.catalogVersion ?? null,
            catalogManifestSha256: snapshot.catalogRevision?.manifestSha256 ?? null,
            permissionId: snapshot.permissionId ?? null,
            principalKind: snapshot.principalKind ?? null,
            principalId: snapshot.principalId ?? null,
            resultingStatus: snapshot.resultingStatus ?? null,
            sourceRevision: snapshot.sourceRevision ?? null,
            configurationKind: snapshot.configurationKind ?? null,
            configurationStatus: snapshot.configurationStatus ?? null,
        });
        insertOutbox.run(
            snapshot.eventId,
            snapshot.schemaVersion,
            JSON.stringify(snapshot),
            snapshot.occurredAtMs,
            snapshot.occurredAtMs
        );
    }
}

const validateAuditEvent = (event: AuditEvent): void => {
    if (
        event.eventId.length === 0 ||
        !Number.isSafeInteger(event.schemaVersion) ||
        event.schemaVersion < 1 ||
        !Number.isSafeInteger(event.occurredAtMs) ||
        event.occurredAtMs < 0 ||
        !isApprovedAuditEvent(event.action, event.reasonCode) ||
        !isAuditOrigin(event.origin) ||
        (event.actor !== undefined && (event.actor.id.length === 0 || event.actor.kind.length === 0)) ||
        (event.subject !== undefined && (event.subject.type.length === 0 || event.subject.id.length === 0)) ||
        !isValidAuditScope(event.scope) ||
        (event.correlationId !== undefined && event.correlationId.length === 0) ||
        (event.coordinationId !== undefined && !UuidV7Schema.safeParse(event.coordinationId).success) ||
        !hasValidCustomerSwitchFields(event) ||
        !isValidMachinePrincipalAuditMetadata(event) ||
        !isValidAuthorizationDecisionAuditMetadata(event) ||
        !isValidPermissionCatalogAuditMetadata(event) ||
        !isValidRoleManagementAuditMetadata(event) ||
        !isValidOrganizationStatusAuditMetadata(event) ||
        !isValidAuthenticationConfigurationAuditMetadata(event)
    ) {
        throw new TypeError('Audit event is invalid.');
    }
};

const snapshotAuditEvent = (event: AuditEvent): AuditEvent =>
    Object.freeze({
        eventId: event.eventId,
        schemaVersion: event.schemaVersion,
        occurredAtMs: event.occurredAtMs,
        action: event.action,
        reasonCode: event.reasonCode,
        origin: event.origin,
        ...(event.actor === undefined
            ? {}
            : { actor: Object.freeze({ kind: event.actor.kind, id: event.actor.id }) }),
        ...(event.subject === undefined
            ? {}
            : { subject: Object.freeze({ type: event.subject.type, id: event.subject.id }) }),
        ...(event.scope === undefined
            ? {}
            : 'kind' in event.scope
              ? { scope: Object.freeze({ kind: event.scope.kind }) }
              : {
                  scope: Object.freeze({
                      customerId: event.scope.customerId,
                      ...(event.scope.tenantId === undefined ? {} : { tenantId: event.scope.tenantId }),
                  }),
                }),
        ...(event.correlationId === undefined ? {} : { correlationId: event.correlationId }),
        ...(event.previousCustomerId === undefined ? {} : { previousCustomerId: event.previousCustomerId }),
        ...(event.targetCustomerId === undefined ? {} : { targetCustomerId: event.targetCustomerId }),
        ...(event.machinePrincipalId === undefined ? {} : { machinePrincipalId: event.machinePrincipalId }),
        ...(event.catalogRevision === undefined
            ? {}
            : { catalogRevision: Object.freeze({ ...event.catalogRevision }) }),
        ...(event.resultingStatus === undefined ? {} : { resultingStatus: event.resultingStatus }),
        ...(event.sourceRevision === undefined ? {} : { sourceRevision: event.sourceRevision }),
        ...(event.configurationKind === undefined ? {} : { configurationKind: event.configurationKind }),
        ...(event.configurationStatus === undefined ? {} : { configurationStatus: event.configurationStatus }),
        ...(event.permissionId === undefined ? {} : { permissionId: event.permissionId }),
        ...(event.principalKind === undefined ? {} : { principalKind: event.principalKind }),
        ...(event.principalId === undefined ? {} : { principalId: event.principalId }),
        ...(event.coordinationId === undefined ? {} : { coordinationId: event.coordinationId }),
    });

const hasValidCustomerSwitchFields = (event: AuditEvent): boolean => {
    const isSwitch = event.action === 'session.customer.switched';
    const hasPrevious = event.previousCustomerId !== undefined;
    const hasTarget = event.targetCustomerId !== undefined;

    if (isSwitch) {
        const validCustomerIds = (() => {
            try {
                parseCustomerId(event.previousCustomerId!);
                parseCustomerId(event.targetCustomerId!);
                return true;
            } catch {
                return false;
            }
        })();

        return (
            hasPrevious &&
            hasTarget &&
            validCustomerIds &&
            event.previousCustomerId!.length > 0 &&
            event.targetCustomerId!.length > 0 &&
            event.previousCustomerId !== event.targetCustomerId &&
            event.actor?.kind === 'user' &&
            event.subject?.type === 'customer-session' &&
            event.subject.id === event.actor.id &&
            event.scope !== undefined &&
            !('kind' in event.scope) &&
            event.scope.customerId === event.targetCustomerId
        );
    }

    return !hasPrevious && !hasTarget;
};

const isValidAuditScope = (scope: AuditEvent['scope']): boolean => {
    if (scope === undefined) {
        return true;
    }

    if ('kind' in scope) {
        return scope.kind === 'platform' && Object.keys(scope).length === 1;
    }

    return (
        typeof scope.customerId === 'string' &&
        scope.customerId.length > 0 &&
        (scope.tenantId === undefined || (typeof scope.tenantId === 'string' && scope.tenantId.length > 0)) &&
        Object.keys(scope).every(key => key === 'customerId' || key === 'tenantId')
    );
};
