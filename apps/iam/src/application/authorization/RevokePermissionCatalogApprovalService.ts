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
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type {
    PermissionCatalogAuditContext,
    PermissionCatalogAuditEventFactoryPort,
    PermissionCatalogRevocationDenialReason,
    PlatformOperatorPermissionCatalogAuditContext,
} from '../ports/PermissionCatalogAuditEventFactoryPort';
import {
    hasActiveOperatorWithFreshProof,
    readAuthenticatedPrincipal,
    type AuthenticatedPlatformOperatorPrincipal,
} from './PlatformOperatorRecentProof';
import { readOperatorCommandOrigin, type OperatorCommandOrigin } from './RoleManagementSupport';
import type { PermissionCatalogRevision } from '../../domain/authorization/PermissionCatalogImportDecision';
import { RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE } from '../../domain/authorization/PermissionCatalogManifest';
import { CustomerIdSchema } from '../../domain/identifiers';
import type { CustomerId } from '../../domain/identifiers';
import { SlugSchema } from '../../types/Slug';

export type RevokePermissionCatalogApprovalCommand = Readonly<{
    customerId: string;
    catalogNamespace: string;
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    authenticatedOperator: unknown;
    /** `http` when called by an operator route (audit origin); anything else is recorded as `internal`. */
    origin?: OperatorCommandOrigin;
}>;

export type PermissionCatalogRevocation = Readonly<{
    catalogNamespace: string;
    customerId: CustomerId;
    /** Catalog revision current when the customer's availability was withdrawn. */
    revision: PermissionCatalogRevision;
    /** Scope approvals that were withdrawn together with the availability approval. */
    revokedPermissionIds: readonly string[];
}>;

/**
 * Withdraws one catalog from one customer: its availability approval and every scope approval go together, and
 * the imported catalog stays untouched for other customers. The change is refused whole, without cascade, while
 * any role owned by that customer still allows or denies one of the catalog's PermissionIds; the operator removes
 * those entries through the audited role-management flow first. Replacing the approval with an empty set remains
 * the immediate stop, since the access decision checks approval on every call. Machine tokens already issued keep
 * their scope ceiling until their maximum five-minute expiry, subject to current RBAC.
 */
export class RevokePermissionCatalogApprovalService {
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

    execute(command: RevokePermissionCatalogApprovalCommand) {
        return executeAuditedCommand<IamTransactionPort, PermissionCatalogRevocation>(this.unitOfWork, transaction => {
            const nowMs = this.readNowMs();
            const principal: AuthenticatedPlatformOperatorPrincipal | undefined = readAuthenticatedPrincipal(
                command?.authenticatedOperator
            );
            const origin = readOperatorCommandOrigin(command?.origin);
            let actor: NonNullable<PermissionCatalogAuditContext['actor']> | undefined;

            const deny = (
                reasonCode: PermissionCatalogRevocationDenialReason,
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

                throw new IamCommandDenied(
                    reasonCode,
                    this.auditEvents.catalogRevocationDenied({
                        ...target,
                        occurredAtMs: this.readNowMs(),
                        context,
                        reasonCode,
                    })
                );
            };

            // Authorize before validating so a non-operator learns nothing about catalogs or customers.
            if (principal === undefined) {
                return deny('operator-not-authorized');
            }

            actor = {
                kind: transaction.platformOperators.findPlatformOperatorStatus(principal.userId) === undefined
                    ? 'user'
                    : 'platform-operator',
                id: principal.userId,
            };

            if (!hasActiveOperatorWithFreshProof(transaction, principal, nowMs, this.clockUncertaintyMs)) {
                return deny('operator-not-authorized');
            }

            const customerResult = CustomerIdSchema.safeParse(command.customerId);
            const catalogNamespace = readCatalogNamespace(command.catalogNamespace);

            if (!customerResult.success || catalogNamespace === undefined) {
                return deny('invalid-command');
            }

            const customerId = customerResult.data;
            const catalog = transaction.permissionCatalogs.findCatalog(catalogNamespace);

            if (catalog === undefined) {
                return deny('catalog-not-found', { customerId });
            }

            const target = Object.freeze({ catalogNamespace, customerId, revision: catalog.revision });
            const approval = transaction.permissionCatalogs.findCustomerApproval(customerId, catalogNamespace);

            if (approval === undefined) {
                return deny('approval-not-found', target);
            }

            if (transaction.permissionCatalogs.findCustomerRoleReferencedPermissionIds(customerId, catalogNamespace).length > 0) {
                return deny('role-references-remain', target);
            }

            if (!transaction.permissionCatalogs.revokeCustomerApproval({ customerId, catalogNamespace })) {
                return deny('approval-not-found', target);
            }

            const context: PlatformOperatorPermissionCatalogAuditContext = Object.freeze({
                origin,
                actor: { kind: 'platform-operator' as const, id: principal.userId },
            });

            return {
                value: Object.freeze({
                    catalogNamespace,
                    customerId,
                    revision: catalog.revision,
                    revokedPermissionIds: approval.permissionIds,
                }),
                auditEvent: this.auditEvents.catalogRevoked({
                    catalogNamespace,
                    customerId,
                    revision: catalog.revision,
                    occurredAtMs: nowMs,
                    context,
                }),
            };
        });
    }

    private readNowMs(): number {
        const nowMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
            throw new RangeError('Permission catalog revocation clock value is invalid.');
        }

        return nowMs;
    }
}

const readCatalogNamespace = (value: unknown): string | undefined =>
    typeof value === 'string' &&
    SlugSchema.safeParse(value).success &&
    value !== RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE
        ? value
        : undefined;
