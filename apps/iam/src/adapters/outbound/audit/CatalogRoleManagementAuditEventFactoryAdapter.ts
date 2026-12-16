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

import type { AuditEvent, AuditRolePrincipalKind } from '../../../application/ports/AuditOutboxPort';
import type {
    RoleAuditContext,
    RoleAuditTarget,
    RoleManagementAuditEventFactoryPort,
} from '../../../application/ports/RoleManagementAuditEventFactoryPort';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';

type SubjectType = 'role' | 'role-permission' | 'role-assignment' | 'role-deny-rule';
type PrincipalRef = Readonly<{ principalKind: AuditRolePrincipalKind; principalId: string }>;

/** Maps reviewed role-management outcomes; the subject is the role and the scope is its concrete owner scope. */
export class CatalogRoleManagementAuditEventFactoryAdapter implements RoleManagementAuditEventFactoryPort {
    constructor(private readonly uuidV7: UuidV7Port) {}

    roleCreated(input: Parameters<RoleManagementAuditEventFactoryPort['roleCreated']>[0]) {
        return this.success('authorization.role.created', 'role', input);
    }

    roleCreationDenied(input: Parameters<RoleManagementAuditEventFactoryPort['roleCreationDenied']>[0]) {
        return this.denial('authorization.role.creation_denied', 'role', input, undefined);
    }

    roleDeleted(input: Parameters<RoleManagementAuditEventFactoryPort['roleDeleted']>[0]) {
        return this.success('authorization.role.deleted', 'role', input);
    }

    roleDeletionDenied(input: Parameters<RoleManagementAuditEventFactoryPort['roleDeletionDenied']>[0]) {
        return this.denial('authorization.role.deletion_denied', 'role', input, input.role);
    }

    rolePermissionAdded(input: Parameters<RoleManagementAuditEventFactoryPort['rolePermissionAdded']>[0]) {
        return this.success('authorization.role.permission_added', 'role-permission', input, {
            permissionId: input.permissionId,
        });
    }

    rolePermissionRemoved(input: Parameters<RoleManagementAuditEventFactoryPort['rolePermissionRemoved']>[0]) {
        return this.success('authorization.role.permission_removed', 'role-permission', input, {
            permissionId: input.permissionId,
        });
    }

    rolePermissionChangeDenied(input: Parameters<RoleManagementAuditEventFactoryPort['rolePermissionChangeDenied']>[0]) {
        return this.denial('authorization.role.permission_change_denied', 'role-permission', input, input.role, {
            ...(input.permissionId === undefined ? {} : { permissionId: input.permissionId }),
        });
    }

    roleAssignmentCreated(input: Parameters<RoleManagementAuditEventFactoryPort['roleAssignmentCreated']>[0]) {
        return this.success('authorization.role.assignment_created', 'role-assignment', input, principalFields(input));
    }

    roleAssignmentCreationDenied(
        input: Parameters<RoleManagementAuditEventFactoryPort['roleAssignmentCreationDenied']>[0]
    ) {
        return this.denial(
            'authorization.role.assignment_creation_denied',
            'role-assignment',
            input,
            input.role,
            input.principal === undefined ? {} : principalFields(input.principal)
        );
    }

    roleAssignmentDeleted(input: Parameters<RoleManagementAuditEventFactoryPort['roleAssignmentDeleted']>[0]) {
        return this.success('authorization.role.assignment_deleted', 'role-assignment', input, principalFields(input));
    }

    roleAssignmentDeletionDenied(
        input: Parameters<RoleManagementAuditEventFactoryPort['roleAssignmentDeletionDenied']>[0]
    ) {
        return this.denial(
            'authorization.role.assignment_deletion_denied',
            'role-assignment',
            input,
            input.role,
            input.principal === undefined ? {} : principalFields(input.principal)
        );
    }

    roleDenyCreated(input: Parameters<RoleManagementAuditEventFactoryPort['roleDenyCreated']>[0]) {
        return this.success('authorization.role.deny_created', 'role-deny-rule', input, {
            permissionId: input.permissionId,
        });
    }

    roleDenyCreationDenied(input: Parameters<RoleManagementAuditEventFactoryPort['roleDenyCreationDenied']>[0]) {
        return this.denial('authorization.role.deny_creation_denied', 'role-deny-rule', input, input.role, {
            ...(input.permissionId === undefined ? {} : { permissionId: input.permissionId }),
        });
    }

    roleDenyDeleted(input: Parameters<RoleManagementAuditEventFactoryPort['roleDenyDeleted']>[0]) {
        return this.success('authorization.role.deny_deleted', 'role-deny-rule', input, {
            permissionId: input.permissionId,
        });
    }

    roleDenyDeletionDenied(input: Parameters<RoleManagementAuditEventFactoryPort['roleDenyDeletionDenied']>[0]) {
        return this.denial('authorization.role.deny_deletion_denied', 'role-deny-rule', input, input.role, {
            ...(input.permissionId === undefined ? {} : { permissionId: input.permissionId }),
        });
    }

    private success(
        action: string,
        subjectType: SubjectType,
        input: Readonly<{ role: RoleAuditTarget; occurredAtMs: number; context: RoleAuditContext }>,
        fields: Partial<Pick<AuditEvent, 'permissionId' | 'principalKind' | 'principalId'>> = {}
    ): AuditEvent {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action,
            reasonCode: 'completed',
            ...envelope(input.context),
            subject: { type: subjectType, id: input.role.roleId },
            scope: input.role.scope,
            ...fields,
        });
    }

    private denial(
        action: string,
        subjectType: SubjectType,
        input: Readonly<{ occurredAtMs: number; context: RoleAuditContext; reasonCode: string }>,
        role: RoleAuditTarget | undefined,
        fields: Partial<Pick<AuditEvent, 'permissionId' | 'principalKind' | 'principalId'>> = {}
    ): AuditEvent {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs: input.occurredAtMs,
            action,
            reasonCode: input.reasonCode,
            ...envelope(input.context),
            ...(role === undefined ? {} : { subject: { type: subjectType, id: role.roleId }, scope: role.scope }),
            ...fields,
        });
    }
}

const principalFields = (principal: PrincipalRef) => ({
    principalKind: principal.principalKind,
    principalId: principal.principalId,
});

const envelope = (context: RoleAuditContext) => ({
    origin: context.origin,
    ...(context.actor === undefined ? {} : { actor: context.actor }),
    ...(context.correlationId === undefined ? {} : { correlationId: context.correlationId }),
    ...(context.coordinationId === undefined ? {} : { coordinationId: context.coordinationId }),
});
