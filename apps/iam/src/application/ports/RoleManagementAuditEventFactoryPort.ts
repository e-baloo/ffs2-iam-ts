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

import type { AuditActorKind, AuditEvent, AuditOrigin, AuditRolePrincipalKind, AuditScope } from './AuditOutboxPort';
import type { UuidV7 } from '../../types/UuidV7';

export type RoleCreationDenialReason =
    | 'role-already-exists'
    | 'owner-scope-unavailable'
    | 'actor-not-authorized'
    | 'invalid-command';
export type RoleDeletionDenialReason = 'role-not-found' | 'actor-not-authorized' | 'invalid-command';
export type RolePermissionChangeDenialReason =
    | 'role-not-found'
    | 'permission-not-found'
    | 'permission-already-assigned'
    | 'permission-not-assigned'
    | 'actor-not-authorized'
    | 'invalid-command';
export type RoleAssignmentCreationDenialReason =
    | 'role-not-found'
    | 'role-conflict'
    | 'principal-not-found'
    | 'principal-unavailable'
    | 'scope-unavailable'
    | 'assignment-already-exists'
    | 'actor-not-authorized'
    | 'invalid-command';
export type RoleAssignmentDeletionDenialReason =
    | 'role-not-found'
    | 'last-administrator'
    | 'assignment-not-found'
    | 'actor-not-authorized'
    | 'invalid-command';
export type RoleDenyCreationDenialReason =
    | 'role-not-found'
    | 'permission-not-found'
    | 'deny-already-exists'
    | 'actor-not-authorized'
    | 'invalid-command';
export type RoleDenyDeletionDenialReason =
    | 'role-not-found'
    | 'deny-not-found'
    | 'actor-not-authorized'
    | 'invalid-command';

export type RoleAuditContext = Readonly<{
    origin: AuditOrigin;
    actor?: Readonly<{ kind: Extract<AuditActorKind, 'user' | 'platform-operator'>; id: string }>;
    correlationId?: string;
    coordinationId?: UuidV7;
}>;

/** Success events always attribute the change to the authorized platform operator. */
export type PlatformOperatorRoleAuditContext = Readonly<
    Omit<RoleAuditContext, 'actor'> & { actor: Readonly<{ kind: 'platform-operator'; id: string }> }
>;

/**
 * Adding or removing a User's assignment are the only role changes a customer administrator may also make
 * (ADR-059/060), so their success events are attributed to either the authorized platform operator or that
 * administrator (a `user`).
 */
export type RoleAssignmentAuditContext = Readonly<
    Omit<RoleAuditContext, 'actor'> & { actor: NonNullable<RoleAuditContext['actor']> }
>;

/** The role and its immutable concrete owner scope, as resolved inside the transaction. */
export type RoleAuditTarget = Readonly<{ roleId: string; scope: AuditScope }>;

type Success<T = unknown> = Readonly<{ role: RoleAuditTarget; occurredAtMs: number; context: PlatformOperatorRoleAuditContext } & T>;
type Denial<TReason extends string, T = unknown> = Readonly<
    { occurredAtMs: number; context: RoleAuditContext; reasonCode: TReason } & T
>;
type PermissionSuccess = Success<{ permissionId: string }>;
type PermissionDenial<TReason extends string> = Denial<
    TReason,
    { role?: RoleAuditTarget; permissionId?: string }
>;
type PrincipalRef = Readonly<{ principalKind: AuditRolePrincipalKind; principalId: string }>;

/** Builds only the reviewed role-management events; no role names, labels or attempted free-form values. */
export type RoleManagementAuditEventFactoryPort = {
    roleCreated(input: Success): AuditEvent;
    roleCreationDenied(input: Denial<RoleCreationDenialReason>): AuditEvent;
    roleDeleted(input: Success): AuditEvent;
    roleDeletionDenied(input: Denial<RoleDeletionDenialReason, { role?: RoleAuditTarget }>): AuditEvent;
    rolePermissionAdded(input: PermissionSuccess): AuditEvent;
    rolePermissionRemoved(input: PermissionSuccess): AuditEvent;
    rolePermissionChangeDenied(input: PermissionDenial<RolePermissionChangeDenialReason>): AuditEvent;
    roleAssignmentCreated(
        input: Readonly<{ role: RoleAuditTarget; occurredAtMs: number; context: RoleAssignmentAuditContext } & PrincipalRef>
    ): AuditEvent;
    roleAssignmentCreationDenied(
        input: Denial<RoleAssignmentCreationDenialReason, { role?: RoleAuditTarget; principal?: PrincipalRef }>
    ): AuditEvent;
    roleAssignmentDeleted(
        input: Readonly<{ role: RoleAuditTarget; occurredAtMs: number; context: RoleAssignmentAuditContext } & PrincipalRef>
    ): AuditEvent;
    roleAssignmentDeletionDenied(
        input: Denial<RoleAssignmentDeletionDenialReason, { role?: RoleAuditTarget; principal?: PrincipalRef }>
    ): AuditEvent;
    roleDenyCreated(input: PermissionSuccess): AuditEvent;
    roleDenyCreationDenied(input: PermissionDenial<RoleDenyCreationDenialReason>): AuditEvent;
    roleDenyDeleted(input: PermissionSuccess): AuditEvent;
    roleDenyDeletionDenied(input: PermissionDenial<RoleDenyDeletionDenialReason>): AuditEvent;
};
