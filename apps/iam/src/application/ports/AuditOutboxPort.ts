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

import type { UuidV7 } from '../../types/UuidV7';

export type AuditActorKind = 'user' | 'platform-operator' | 'machine-principal' | 'system';
export type AuditOrigin = 'http' | 'grpc' | 'local-bootstrap' | 'organization-consumer' | 'internal';
export type AuditRolePrincipalKind = 'user' | 'machine-principal';
export type AuditScope =
    | Readonly<{ kind: 'platform' }>
    | Readonly<{ customerId: string; tenantId?: string }>;

export type AuditOrganizationStatus = 'active' | 'suspended' | 'deleted';

/** Reviewed, finite kinds of customer authentication configuration that an operator can change (docs/16 family 5). */
export type AuditConfigurationKind = 'oidc-connection-approval' | 'human-assurance-policy';

export type AuditConfigurationStatus = 'active' | 'revoked';

export type AuditCatalogRevision = Readonly<{
    catalogVersion: number;
    manifestSha256: string;
}>;

/** Fixed-shape audit data; intentionally has no arbitrary metadata or credential field. */
export type AuditEvent = {
    readonly eventId: string;
    readonly schemaVersion: number;
    readonly occurredAtMs: number;
    readonly action: string;
    readonly reasonCode: string;
    readonly origin: string;
    readonly actor?: Readonly<{ kind: AuditActorKind; id: string }>;
    readonly subject?: Readonly<{ type: string; id: string }>;
    readonly scope?: AuditScope;
    /** Present only on `session.customer.switched`; fixed, reviewed switch metadata. */
    readonly previousCustomerId?: string;
    /** Present only on `session.customer.switched`; fixed, reviewed switch metadata. */
    readonly targetCustomerId?: string;
    /** Present on machine-binding events to link the binding to its IAM principal. */
    readonly machinePrincipalId?: string;
    /** Present only on the approved permission-catalog import/approval event family. */
    readonly catalogRevision?: AuditCatalogRevision;
    /** Present only on the approved role-management events that name one exact PermissionId. */
    readonly permissionId?: string;
    /** Present only on role assignment events; paired with `principalId`. */
    readonly principalKind?: AuditRolePrincipalKind;
    /** Present only on role assignment events; never a credential. */
    readonly principalId?: string;
    /** Present only on a committed Organization status application (`organization.*.status_applied`). */
    readonly resultingStatus?: AuditOrganizationStatus;
    /** Present only with `resultingStatus`: the source revision that produced the transition. */
    readonly sourceRevision?: number;
    /** Present only on `authentication.configuration_*` events: which configuration, never its content. */
    readonly configurationKind?: AuditConfigurationKind;
    /** Present only on a committed `authentication.configuration_changed`: the state the configuration now has. */
    readonly configurationStatus?: AuditConfigurationStatus;
    readonly correlationId?: string;
    readonly coordinationId?: UuidV7;
};

/** Appends required audit evidence and its outbox delivery record in the current transaction. */
export type AuditOutboxPort = {
    append(event: AuditEvent): void;
};
