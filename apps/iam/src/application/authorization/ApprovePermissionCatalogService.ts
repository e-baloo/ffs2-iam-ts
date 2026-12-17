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
import type { ClockPort } from '../ports/ClockPort';
import type {
    PermissionCatalogAuditContext,
    PermissionCatalogAuditEventFactoryPort,
    PlatformOperatorPermissionCatalogAuditContext,
} from '../ports/PermissionCatalogAuditEventFactoryPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import { hasActiveOperatorWithFreshProof, readAuthenticatedPrincipal } from './PlatformOperatorRecentProof';
import { readOperatorCommandOrigin, type OperatorCommandOrigin } from './RoleManagementSupport';
import type { PermissionCatalogRevision } from '../../domain/authorization/PermissionCatalogImportDecision';
import { planPermissionCatalogScopeApprovalReplacement } from '../../domain/authorization/PermissionCatalogScopeApprovalReplacement';
import { RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE } from '../../domain/authorization/PermissionCatalogManifest';
import { CustomerIdSchema } from '../../domain/identifiers';
import type { CustomerId } from '../../domain/identifiers';
import { SlugSchema } from '../../types/Slug';

export type ApprovePermissionCatalogCommand = Readonly<{
    customerId: string;
    catalogNamespace: string;
    /** Optimistic revision reviewed by the operator; approval never follows a moving latest revision. */
    expectedRevision: PermissionCatalogRevision;
    /** Complete replacement set, including an empty set when no PermissionIds should be approved. */
    requestedPermissionIds: readonly string[];
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    authenticatedOperator: unknown;
    /** `http` when called by an operator route (audit origin); anything else is recorded as `internal`. */
    origin?: OperatorCommandOrigin;
}>;

export type PermissionCatalogApprovalChange = Readonly<{
    catalogNamespace: string;
    customerId: string;
    revision: PermissionCatalogRevision;
    permissionIds: readonly string[];
    change: 'created' | 'replaced' | 'unchanged';
}>;

/**
 * Explicitly enables one catalog and replaces that customer's complete machine-scope ceiling.
 * The approver must be active at the effect point and distinct from the recorded importer.
 */
export class ApprovePermissionCatalogService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: PermissionCatalogAuditEventFactoryPort,
        private readonly clockUncertaintyMs: number
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Provider clock uncertainty must be a non-negative safe integer.');
        }
    }

    execute(command: ApprovePermissionCatalogCommand) {
        return executeAuditedCommand<IamTransactionPort, PermissionCatalogApprovalChange>(this.unitOfWork, transaction => {
            const nowMs = this.readNowMs();
            const customerResult = CustomerIdSchema.safeParse(command?.customerId);
            const customerId: CustomerId | undefined = customerResult.success ? customerResult.data : undefined;
            const catalogNamespace = readCatalogNamespace(command?.catalogNamespace);
            const expectedRevision = readRevision(command?.expectedRevision);
            const requestedPermissionIds = Array.isArray(command?.requestedPermissionIds)
                ? command.requestedPermissionIds
                : undefined;
            const principal = readAuthenticatedPrincipal(command?.authenticatedOperator);
            const origin = readOperatorCommandOrigin(command?.origin);
            let actor: AuditEventActor | undefined;

            const deny = (
                reasonCode:
                    | 'catalog-not-found'
                    | 'revision-not-imported'
                    | 'approver-not-authorized'
                    | 'invalid-command',
                target: Readonly<{
                    catalogNamespace?: string;
                    customerId?: CustomerId;
                    revision?: PermissionCatalogRevision;
                }> = {}
            ): never => {
                const context: PermissionCatalogAuditContext = Object.freeze({
                    origin,
                    ...(actor === undefined ? {} : { actor }),
                });
                const auditEvent = this.auditEvents.catalogApprovalDenied({
                    ...target,
                    occurredAtMs: this.readNowMs(),
                    context,
                    reasonCode,
                });

                throw new IamCommandDenied(reasonCode, auditEvent);
            };

            if (
                customerId === undefined ||
                catalogNamespace === undefined ||
                expectedRevision === undefined ||
                requestedPermissionIds === undefined
            ) {
                return deny('invalid-command');
            }

            if (principal === undefined) {
                return deny('approver-not-authorized');
            }

            const resolvedNamespace = catalogNamespace;
            const requestedCustomerId = customerId;
            const revisionToApprove = expectedRevision;
            const requestedIds = requestedPermissionIds;
            const resolvedOperatorUserId = principal.userId;
            const operatorStatus = transaction.platformOperators.findPlatformOperatorStatus(resolvedOperatorUserId);
            actor = {
                kind: operatorStatus === undefined ? 'user' : 'platform-operator',
                id: resolvedOperatorUserId,
            };

            if (
                operatorStatus !== 'active' ||
                !hasActiveOperatorWithFreshProof(transaction, principal, nowMs, this.clockUncertaintyMs)
            ) {
                return deny('approver-not-authorized');
            }

            const approverUserId = resolvedOperatorUserId;

            if (transaction.memberships.findCustomerStatus(requestedCustomerId) === undefined) {
                return deny('invalid-command');
            }

            const catalog = transaction.permissionCatalogs.findCatalog(resolvedNamespace);

            if (catalog === undefined) {
                return deny('catalog-not-found', { customerId: requestedCustomerId });
            }

            const catalogTarget = Object.freeze({
                catalogNamespace: resolvedNamespace,
                customerId: requestedCustomerId,
                revision: catalog.revision,
            });

            if (
                catalog.importedByOperatorUserId === undefined ||
                !sameRevision(catalog.revision, revisionToApprove)
            ) {
                return deny('revision-not-imported', catalogTarget);
            }

            if (catalog.importedByOperatorUserId === approverUserId) {
                return deny('approver-not-authorized', catalogTarget);
            }

            const existingApproval = transaction.permissionCatalogs.findCustomerApproval(
                requestedCustomerId,
                resolvedNamespace
            );
            const plan = planPermissionCatalogScopeApprovalReplacement({
                catalogNamespace: resolvedNamespace,
                catalogPermissionIds: catalog.permissionIds,
                currentApprovedPermissionIds: existingApproval?.permissionIds ?? [],
                requestedPermissionIds: requestedIds,
            });

            if (plan.status !== 'accepted') {
                return deny('invalid-command', catalogTarget);
            }

            const effectAtMs = this.readNowMs();

            if (!hasActiveOperatorWithFreshProof(transaction, principal, effectAtMs, this.clockUncertaintyMs)) {
                return deny('approver-not-authorized', catalogTarget);
            }

            if (existingApproval !== undefined && plan.change === 'unchanged') {
                return {
                    value: Object.freeze({
                        catalogNamespace,
                        customerId: requestedCustomerId,
                        revision: catalog.revision,
                        permissionIds: plan.permissionIds,
                        change: 'unchanged' as const,
                    }),
                };
            }

            transaction.permissionCatalogs.replaceCustomerApproval({
                customerId: requestedCustomerId,
                catalogNamespace: resolvedNamespace,
                permissionIds: plan.permissionIds,
                approvedAtMs: effectAtMs,
                approvedByOperatorUserId: approverUserId,
            });

            const context: PlatformOperatorPermissionCatalogAuditContext = Object.freeze({
                origin,
                actor: { kind: 'platform-operator' as const, id: approverUserId },
            });
            const auditEvent = this.auditEvents.catalogApproved({
                catalogNamespace: resolvedNamespace,
                customerId: requestedCustomerId,
                revision: catalog.revision,
                occurredAtMs: effectAtMs,
                context,
            });

            return {
                value: Object.freeze({
                    catalogNamespace,
                    customerId: requestedCustomerId,
                    revision: catalog.revision,
                    permissionIds: plan.permissionIds,
                    change: existingApproval === undefined ? ('created' as const) : ('replaced' as const),
                }),
                auditEvent,
            };
        });
    }

    private readNowMs(): number {
        const nowMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
            throw new RangeError('Permission catalog approval clock value is invalid.');
        }

        return nowMs;
    }
}

type AuditEventActor = NonNullable<PermissionCatalogAuditContext['actor']>;

const readCatalogNamespace = (value: unknown): string | undefined =>
    typeof value === 'string' &&
    SlugSchema.safeParse(value).success &&
    value !== RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE
        ? value
        : undefined;

const readRevision = (value: unknown): PermissionCatalogRevision | undefined => {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
        return undefined;
    }

    const revision = value as Record<string, unknown>;
    const keys = Object.keys(revision);

    if (
        keys.length !== 2 ||
        !Object.hasOwn(revision, 'catalogVersion') ||
        !Object.hasOwn(revision, 'manifestSha256') ||
        !Number.isSafeInteger(revision.catalogVersion) ||
        (revision.catalogVersion as number) < 1 ||
        typeof revision.manifestSha256 !== 'string' ||
        !/^[0-9a-f]{64}(?![\s\S])/.test(revision.manifestSha256)
    ) {
        return undefined;
    }

    return Object.freeze({
        catalogVersion: revision.catalogVersion as number,
        manifestSha256: revision.manifestSha256,
    });
};

const sameRevision = (left: PermissionCatalogRevision, right: PermissionCatalogRevision): boolean =>
    left.catalogVersion === right.catalogVersion && left.manifestSha256 === right.manifestSha256;
