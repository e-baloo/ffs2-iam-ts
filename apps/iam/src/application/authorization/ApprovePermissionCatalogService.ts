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

import { AuthenticationProofV1Schema, isAuthenticationProofFreshAt } from '../authentication/AuthenticationProof';
import type { AuthenticatedCustomerPrincipal } from '../authentication/AuthenticateCustomerAccessTokenService';
import { executeAuditedCommand, IamCommandDenied } from '../commands/executeAuditedCommand';
import type { ClockPort } from '../ports/ClockPort';
import type {
    PermissionCatalogAuditContext,
    PermissionCatalogAuditEventFactoryPort,
    PlatformOperatorPermissionCatalogAuditContext,
} from '../ports/PermissionCatalogAuditEventFactoryPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { PermissionCatalogRevision } from '../../domain/authorization/PermissionCatalogImportDecision';
import { planPermissionCatalogScopeApprovalReplacement } from '../../domain/authorization/PermissionCatalogScopeApprovalReplacement';
import { RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE } from '../../domain/authorization/PermissionCatalogManifest';
import { CustomerIdSchema } from '../../domain/identifiers';
import type { CustomerId } from '../../domain/identifiers';
import { SlugSchema } from '../../types/Slug';
import { UuidV7Schema } from '../../types/UuidV7';

export type ApprovePermissionCatalogCommand = Readonly<{
    customerId: string;
    catalogNamespace: string;
    /** Optimistic revision reviewed by the operator; approval never follows a moving latest revision. */
    expectedRevision: PermissionCatalogRevision;
    /** Complete replacement set, including an empty set when no PermissionIds should be approved. */
    requestedPermissionIds: readonly string[];
    /** Must be the principal returned by current IAM access-token authentication, not request-supplied fields. */
    authenticatedOperator: AuthenticatedCustomerPrincipal;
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
                    origin: 'internal',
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

            const verifiedSessionEvidence = readCurrentOperatorSessionEvidence(transaction, principal, nowMs);

            if (
                operatorStatus !== 'active' ||
                verifiedSessionEvidence === undefined ||
                !isAuthenticationProofFreshAt(verifiedSessionEvidence.proof, nowMs, {
                    clockUncertaintyMs: this.clockUncertaintyMs,
                    timestampPrecisionMs: verifiedSessionEvidence.timestampPrecisionMs,
                })
            ) {
                return deny('approver-not-authorized');
            }

            const approverUserId = resolvedOperatorUserId;

            if (transaction.memberships.findCustomerStatus(requestedCustomerId) === undefined) {
                return deny('invalid-command');
            }

            const catalog = transaction.permissionCatalogs.findCatalogForApproval(resolvedNamespace);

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

            const effectSessionEvidence = readCurrentOperatorSessionEvidence(transaction, principal, effectAtMs);

            if (
                transaction.platformOperators.findPlatformOperatorStatus(approverUserId) !== 'active' ||
                effectSessionEvidence === undefined ||
                !isAuthenticationProofFreshAt(effectSessionEvidence.proof, effectAtMs, {
                    clockUncertaintyMs: this.clockUncertaintyMs,
                    timestampPrecisionMs: effectSessionEvidence.timestampPrecisionMs,
                })
            ) {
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
                origin: 'internal',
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

const readAuthenticatedPrincipal = (value: unknown): AuthenticatedCustomerPrincipal | undefined => {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
        return undefined;
    }

    const principal = value as Record<string, unknown>;
    const userId = principal.userId;
    const sessionId = UuidV7Schema.safeParse(principal.sessionId);
    const customerId = CustomerIdSchema.safeParse(principal.customerId);
    const authenticationConnectionId = principal.authenticationConnectionId;
    const authenticationEvidence = principal.authenticationEvidence;

    if (
        typeof userId !== 'string' ||
        userId.length === 0 ||
        !sessionId.success ||
        !customerId.success ||
        !Number.isSafeInteger(principal.userSecurityEpoch) ||
        (principal.userSecurityEpoch as number) < 0 ||
        !Number.isSafeInteger(principal.accessTokenExpiresAtMs) ||
        (principal.accessTokenExpiresAtMs as number) < 1 ||
        !Number.isSafeInteger(principal.sessionVersion) ||
        (principal.sessionVersion as number) < 0 ||
        !(
            authenticationConnectionId === null ||
            (typeof authenticationConnectionId === 'string' &&
                authenticationConnectionId.length > 0 &&
                authenticationConnectionId.length <= 128)
        ) ||
        authenticationEvidence === null ||
        typeof authenticationEvidence !== 'object' ||
        Array.isArray(authenticationEvidence)
    ) {
        return undefined;
    }

    const evidence = authenticationEvidence as Record<string, unknown>;
    const proof = AuthenticationProofV1Schema.safeParse(evidence.proof);

    if (!proof.success || !Number.isSafeInteger(evidence.timestampPrecisionMs) || (evidence.timestampPrecisionMs as number) < 1) {
        return undefined;
    }

    return Object.freeze({
        userId,
        sessionId: sessionId.data,
        customerId: customerId.data,
        userSecurityEpoch: principal.userSecurityEpoch as number,
        accessTokenExpiresAtMs: principal.accessTokenExpiresAtMs as number,
        sessionVersion: principal.sessionVersion as number,
        authenticationConnectionId,
        authenticationEvidence: Object.freeze({
            proof: Object.freeze(proof.data),
            timestampPrecisionMs: evidence.timestampPrecisionMs as number,
        }),
    });
};

const readCurrentOperatorSessionEvidence = (
    transaction: IamTransactionPort,
    principal: AuthenticatedCustomerPrincipal,
    nowMs: number
): AuthenticatedCustomerPrincipal['authenticationEvidence'] | undefined => {
    const session = transaction.sessions.findCustomerSession(principal.sessionId);

    if (
        session === undefined ||
        session.sessionId !== principal.sessionId ||
        session.userId !== principal.userId ||
        session.customerId !== principal.customerId ||
        session.version !== principal.sessionVersion ||
        session.userSecurityEpoch !== principal.userSecurityEpoch ||
        session.revokedAtMs !== null ||
        session.createdAtMs > nowMs ||
        session.lastActivityAtMs > nowMs ||
        session.idleTimeoutMs < 1 ||
        session.idleExpiresAtMs <= nowMs ||
        session.absoluteExpiresAtMs <= nowMs ||
        principal.accessTokenExpiresAtMs <= nowMs ||
        principal.accessTokenExpiresAtMs > Math.min(session.idleExpiresAtMs, session.absoluteExpiresAtMs) ||
        principal.authenticationConnectionId !== session.authenticationConnectionId ||
        transaction.identities.findUserStatus(principal.userId) !== 'active' ||
        transaction.identities.findUserSecurityEpoch(principal.userId) !== principal.userSecurityEpoch ||
        transaction.memberships.findCustomerMembership(principal.userId, principal.customerId)?.status !== 'active' ||
        transaction.memberships.findCustomerStatus(principal.customerId) !== 'active' ||
        session.authenticationEvidence === null ||
        !sameAuthenticationEvidence(session.authenticationEvidence, principal.authenticationEvidence)
    ) {
        return undefined;
    }

    return session.authenticationEvidence;
};

const sameAuthenticationEvidence = (
    left: AuthenticatedCustomerPrincipal['authenticationEvidence'],
    right: AuthenticatedCustomerPrincipal['authenticationEvidence']
): boolean =>
    left.timestampPrecisionMs === right.timestampPrecisionMs &&
    left.proof.version === right.proof.version &&
    left.proof.method === right.proof.method &&
    left.proof.uv === right.proof.uv &&
    left.proof.authenticated_at_ms === right.proof.authenticated_at_ms;

const sameRevision = (left: PermissionCatalogRevision, right: PermissionCatalogRevision): boolean =>
    left.catalogVersion === right.catalogVersion && left.manifestSha256 === right.manifestSha256;
