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

import { executeAuditedCommand, IamCommandDenied } from '../commands/executeAuditedCommand';
import type { PreparePermissionCatalogImportService } from '../permissions/PreparePermissionCatalogImportService';
import type { ClockPort } from '../ports/ClockPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type {
    PermissionCatalogAuditContext,
    PermissionCatalogAuditEventFactoryPort,
    PermissionCatalogImportDenialReason,
    PlatformOperatorPermissionCatalogAuditContext,
} from '../ports/PermissionCatalogAuditEventFactoryPort';
import { decidePermissionCatalogImport } from '../../domain/authorization/PermissionCatalogImportDecision';
import type { PermissionCatalogRevision } from '../../domain/authorization/PermissionCatalogImportDecision';
import { hasActiveOperatorWithFreshProof, readAuthenticatedPrincipal } from './PlatformOperatorRecentProof';
import { readOperatorCommandOrigin, type OperatorCommandOrigin } from './RoleManagementSupport';

export type ImportPermissionCatalogCommand = Readonly<{
    /** Untrusted manifest body; only its validated canonical form is fingerprinted and persisted. */
    manifest: unknown;
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    authenticatedOperator: unknown;
    /** `http` when called by an operator route (audit origin); anything else is recorded as `internal`. */
    origin?: OperatorCommandOrigin;
}>;

export type PermissionCatalogImportChange = Readonly<{
    catalogNamespace: string;
    revision: PermissionCatalogRevision;
    change: 'created' | 'advanced' | 'unchanged';
    addedPermissionIds: readonly string[];
    removedPermissionIds: readonly string[];
}>;

/**
 * Imports one business-BC permission catalog revision on the authority of an active platform operator with
 * strictly fresh proof (V1 trust anchor; no BC signature or remote source). The whole revision is rejected when it
 * would remove a PermissionId still referenced by IAM state, or rebind the catalog to another resource.
 */
export class ImportPermissionCatalogService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: PermissionCatalogAuditEventFactoryPort,
        private readonly preparer: PreparePermissionCatalogImportService,
        private readonly clockUncertaintyMs: number
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Provider clock uncertainty must be a non-negative safe integer.');
        }
    }

    execute(command: ImportPermissionCatalogCommand) {
        return executeAuditedCommand<IamTransactionPort, PermissionCatalogImportChange>(this.unitOfWork, transaction => {
            const nowMs = this.readNowMs();
            const principal = readAuthenticatedPrincipal(command?.authenticatedOperator);
            const origin = readOperatorCommandOrigin(command?.origin);
            let actor: PermissionCatalogAuditContext['actor'];

            const deny = (
                reasonCode: PermissionCatalogImportDenialReason,
                target: Readonly<{ catalogNamespace?: string; revision?: PermissionCatalogRevision }> = {}
            ): never => {
                const context: PermissionCatalogAuditContext = Object.freeze({
                    origin,
                    ...(actor === undefined ? {} : { actor }),
                });
                const auditEvent = this.auditEvents.catalogImportDenied({
                    ...target,
                    occurredAtMs: this.readNowMs(),
                    context,
                    reasonCode,
                });

                throw new IamCommandDenied(reasonCode, auditEvent);
            };

            // Authorize before inspecting the manifest so an untrusted caller learns nothing about its validity.
            if (principal === undefined) {
                return deny('source-untrusted');
            }

            const importerUserId = principal.userId;
            actor = {
                kind:
                    transaction.platformOperators.findPlatformOperatorStatus(importerUserId) === undefined
                        ? 'user'
                        : 'platform-operator',
                id: importerUserId,
            };

            if (!hasActiveOperatorWithFreshProof(transaction, principal, nowMs, this.clockUncertaintyMs)) {
                return deny('source-untrusted');
            }

            const prepared = this.preparer.execute(command?.manifest);

            if (prepared.status === 'temporarily-unavailable') {
                throw new Error('Permission catalog manifest digest is temporarily unavailable.');
            }

            if (prepared.status !== 'prepared') {
                return deny('schema-rejected');
            }

            const { manifest } = prepared;
            const catalogNamespace = manifest.catalogNamespace;
            const revision: PermissionCatalogRevision = Object.freeze({
                catalogVersion: manifest.catalogVersion,
                manifestSha256: prepared.manifestSha256,
            });
            const target = Object.freeze({ catalogNamespace, revision });
            const current = transaction.permissionCatalogs.findCatalog(catalogNamespace);
            const decision = decidePermissionCatalogImport(current?.revision, revision);

            if (decision.status === 'rejected') {
                return deny(decision.reason === 'invalid-revision' ? 'schema-rejected' : 'revision-stale', target);
            }

            if (decision.status === 'unchanged') {
                return {
                    value: Object.freeze({
                        catalogNamespace,
                        revision,
                        change: 'unchanged' as const,
                        addedPermissionIds: Object.freeze([]),
                        removedPermissionIds: Object.freeze([]),
                    }),
                };
            }

            // A resource identifier is the catalog's audience binding and never moves between namespaces.
            if (current !== undefined && current.resourceIdentifier !== manifest.resourceIdentifier) {
                return deny('invalid-command', target);
            }

            const resourceOwner = transaction.permissionCatalogs.findCatalogNamespaceByResourceIdentifier(
                manifest.resourceIdentifier
            );

            if (resourceOwner !== undefined && resourceOwner !== catalogNamespace) {
                return deny('invalid-command', target);
            }

            const currentPermissionIds = new Set(current?.permissionIds ?? []);
            const nextPermissionIds = new Set(manifest.permissionIds);
            const removedPermissionIds = [...currentPermissionIds].filter(id => !nextPermissionIds.has(id)).sort();
            const addedPermissionIds = [...nextPermissionIds].filter(id => !currentPermissionIds.has(id)).sort();

            if (
                removedPermissionIds.length > 0 &&
                transaction.permissionCatalogs.findReferencedPermissionIds(catalogNamespace, removedPermissionIds)
                    .length > 0
            ) {
                return deny('invalid-command', target);
            }

            const effectAtMs = this.readNowMs();

            if (!hasActiveOperatorWithFreshProof(transaction, principal, effectAtMs, this.clockUncertaintyMs)) {
                return deny('source-untrusted', target);
            }

            transaction.permissionCatalogs.applyCatalogImport({
                catalogNamespace,
                resourceIdentifier: manifest.resourceIdentifier,
                revision,
                permissionIds: manifest.permissionIds,
                importedAtMs: effectAtMs,
                importedByOperatorUserId: importerUserId,
            });

            const context: PlatformOperatorPermissionCatalogAuditContext = Object.freeze({
                origin,
                actor: { kind: 'platform-operator' as const, id: importerUserId },
            });
            const auditEvent = this.auditEvents.catalogImported({
                catalogNamespace,
                revision,
                occurredAtMs: effectAtMs,
                context,
            });

            return {
                value: Object.freeze({
                    catalogNamespace,
                    revision,
                    change: decision.change,
                    addedPermissionIds: Object.freeze(addedPermissionIds),
                    removedPermissionIds: Object.freeze(removedPermissionIds),
                }),
                auditEvent,
            };
        });
    }

    private readNowMs(): number {
        const nowMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
            throw new RangeError('Permission catalog import clock value is invalid.');
        }

        return nowMs;
    }
}
