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

import type { AuditCatalogRevision, AuditEvent, AuditOrigin } from './AuditOutboxPort';
import type { CustomerId } from '../../domain/identifiers';
import type { UuidV7 } from '../../types/UuidV7';

export type PermissionCatalogImportDenialReason =
    | 'revision-stale'
    | 'schema-rejected'
    | 'source-untrusted'
    | 'invalid-command';

export type PermissionCatalogApprovalDenialReason =
    | 'catalog-not-found'
    | 'revision-not-imported'
    | 'approver-not-authorized'
    | 'invalid-command';

export type PermissionCatalogRevocationDenialReason =
    | 'catalog-not-found'
    | 'approval-not-found'
    | 'role-references-remain'
    | 'operator-not-authorized'
    | 'invalid-command';

export type PermissionCatalogAuditContext = Readonly<{
    origin: AuditOrigin;
    actor?: AuditEvent['actor'];
    correlationId?: string;
    coordinationId?: UuidV7;
}>;

export type PlatformOperatorPermissionCatalogAuditContext = Readonly<
    Omit<PermissionCatalogAuditContext, 'actor'> & {
        actor: Readonly<{ kind: 'platform-operator'; id: string }>;
    }
>;

export type PermissionCatalogAuditEventFactoryPort = {
    catalogImported(input: Readonly<{
        catalogNamespace: string;
        revision: AuditCatalogRevision;
        occurredAtMs: number;
        context: PlatformOperatorPermissionCatalogAuditContext;
    }>): AuditEvent;
    catalogImportDenied(input: Readonly<{
        catalogNamespace?: string;
        revision?: AuditCatalogRevision;
        occurredAtMs: number;
        /** Denials may be attributed to a non-operator User, or to no actor when the caller was not resolved. */
        context: PermissionCatalogAuditContext;
        reasonCode: PermissionCatalogImportDenialReason;
    }>): AuditEvent;
    catalogApproved(input: Readonly<{
        catalogNamespace: string;
        customerId: CustomerId;
        revision: AuditCatalogRevision;
        occurredAtMs: number;
        context: PermissionCatalogAuditContext;
    }>): AuditEvent;
    catalogApprovalDenied(input: Readonly<{
        catalogNamespace?: string;
        customerId?: CustomerId;
        revision?: AuditCatalogRevision;
        occurredAtMs: number;
        context: PermissionCatalogAuditContext;
        reasonCode: PermissionCatalogApprovalDenialReason;
    }>): AuditEvent;
    catalogRevoked(input: Readonly<{
        catalogNamespace: string;
        customerId: CustomerId;
        /** Catalog revision current at the moment the customer's availability was withdrawn. */
        revision: AuditCatalogRevision;
        occurredAtMs: number;
        context: PlatformOperatorPermissionCatalogAuditContext;
    }>): AuditEvent;
    catalogRevocationDenied(input: Readonly<{
        catalogNamespace?: string;
        customerId?: CustomerId;
        revision?: AuditCatalogRevision;
        occurredAtMs: number;
        context: PermissionCatalogAuditContext;
        reasonCode: PermissionCatalogRevocationDenialReason;
    }>): AuditEvent;
};
