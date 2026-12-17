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

import { Controller, Delete, Get, Inject, Param, Post, Put, Req, Res, UseGuards } from '@nestjs/common';
import type { ProvisionCustomerIamAdminService } from '../../../application/authorization/ProvisionCustomerIamAdminService';
import type { ApprovePermissionCatalogService } from '../../../application/authorization/ApprovePermissionCatalogService';
import type { ImportPermissionCatalogService } from '../../../application/authorization/ImportPermissionCatalogService';
import type { ListPlatformOperatorsService } from '../../../application/authorization/ListPlatformOperatorsService';
import type { RevokePermissionCatalogApprovalService } from '../../../application/authorization/RevokePermissionCatalogApprovalService';
import type { ManagePlatformOperatorService } from '../../../application/identities/ManagePlatformOperatorService';
import type { ManageUserStatusService } from '../../../application/identities/ManageUserStatusService';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { CustomerIdSchema } from '../../../domain/identifiers';
import { SlugSchema } from '../../../types/Slug';
import { ApiContract } from '../../../contracts/http/HttpOperationContract';
import {
    CatalogApprovalBodySchema,
    UserStatusBodySchema,
    operatorAdministrationContracts,
} from '../../../contracts/http/OperatorAdministrationHttpContract';
import {
    AuthorizedPlatformOperator,
    PlatformOperatorGuard,
    RequirePlatformOperator,
    type AuthorizedPlatformOperatorPrincipal,
} from './PlatformOperatorGuard';
import {
    NOT_FOUND_BODY,
    UNAVAILABLE_BODY,
    USER_ID_PATTERN,
    hasJsonContentType,
    readNumberedPageQuery,
    sendJson,
    type HttpReply,
    type HttpRequest,
} from './HumanHttpSupport';

/**
 * Platform-operator routes (ADR-064). The guard admits only an active platform operator with strictly fresh
 * (`PT5M`) proof, every route here being a sensitive effect; anyone else authenticated gets the generic `404` of
 * an unknown route. The target (User, customer) always comes from the path; the global operator token (ADR-065/066)
 * carries no customer at all. The use cases re-derive operator authority and proof inside
 * their own transaction and write the audit evidence; this controller only maps their outcome to HTTP.
 */
@Controller('operator')
@UseGuards(PlatformOperatorGuard)
export class OperatorController {
    constructor(
        @Inject(IAM_DI_TOKENS.USER_STATUS_MANAGER) private readonly userStatuses: ManageUserStatusService | null,
        @Inject(IAM_DI_TOKENS.CUSTOMER_IAM_ADMIN_PROVISIONER)
        private readonly adminProvisioner: ProvisionCustomerIamAdminService | null,
        @Inject(IAM_DI_TOKENS.PLATFORM_OPERATOR_MANAGER)
        private readonly platformOperators: ManagePlatformOperatorService | null,
        @Inject(IAM_DI_TOKENS.PLATFORM_OPERATOR_LISTER)
        private readonly operatorLister: ListPlatformOperatorsService | null,
        @Inject(IAM_DI_TOKENS.PERMISSION_CATALOG_IMPORTER)
        private readonly catalogImporter: ImportPermissionCatalogService | null,
        @Inject(IAM_DI_TOKENS.PERMISSION_CATALOG_APPROVER)
        private readonly catalogApprover: ApprovePermissionCatalogService | null,
        @Inject(IAM_DI_TOKENS.PERMISSION_CATALOG_REVOKER)
        private readonly catalogRevoker: RevokePermissionCatalogApprovalService | null
    ) {}

    /**
     * Suspends or reactivates a User in every customer (ADR-062). The body is exactly
     * `{"status": "active" | "suspended"}`. Suspension revokes all the User's sessions; suspending the last usable
     * platform operator is `409 last-platform-operator`; a deleted User is `409 user-unavailable`; an unknown or
     * malformed User id is `404`. A User already in the requested status is still `204`.
     */
    @Put('users/:userId/status')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorAdministrationContracts.setUserStatus)
    setUserStatus(
        @Param('userId') userId: string,
        @Req() request: HttpRequest,
        @AuthorizedPlatformOperator() operator: AuthorizedPlatformOperatorPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        if (!hasJsonContentType(request)) {
            return sendJson(reply, 415, { error: 'unsupported-media-type' });
        }

        const parsedStatus = UserStatusBodySchema.safeParse(request.body);
        const status = parsedStatus.success ? parsedStatus.data.status : undefined;

        if (status === undefined) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        if (operator === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (this.userStatuses === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        if (!USER_ID_PATTERN.test(userId)) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const command = { userId, authenticatedOperator: operator, origin: 'http' as const };
            const result = status === 'suspended' ? this.userStatuses.suspendUser(command) : this.userStatuses.reactivateUser(command);

            if (result.status === 'completed') {
                return reply.code(204).send();
            }

            switch (result.reasonCode) {
                case 'last-platform-operator':
                case 'user-unavailable':
                    return sendJson(reply, 409, { error: result.reasonCode });
                case 'actor-not-authorized':
                    return sendJson(reply, 403, { error: 'forbidden' });
                default:
                    return sendJson(reply, 404, NOT_FOUND_BODY);
            }
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    /**
     * Makes an existing User an administrator of a customer (ADR-058), creating the customer's reserved
     * `customer-iam-admin` role on first use. The request has no body. `201` with the role id, the User id and whether
     * the role was just created; a repeat is `409 assignment-already-exists` (the use case audits it as a denial),
     * a suspended or unknown User is `409 principal-unavailable`, and a customer that is unknown or inactive, or where
     * the User is not an active member, is `409 scope-unavailable`. A malformed customer or User id is `404`.
     */
    @Post('customers/:customerId/administrators/:userId')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorAdministrationContracts.provisionCustomerAdministrator)
    provisionCustomerAdministrator(
        @Param('customerId') customerId: string,
        @Param('userId') userId: string,
        @AuthorizedPlatformOperator() operator: AuthorizedPlatformOperatorPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        if (operator === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (this.adminProvisioner === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        if (!CustomerIdSchema.safeParse(customerId).success || !USER_ID_PATTERN.test(userId)) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = this.adminProvisioner.provision({
                customerId,
                userId,
                authenticatedOperator: operator,
                origin: 'http',
            });

            if (result.status === 'completed') {
                return sendJson(reply, 201, {
                    role_id: result.value.roleId,
                    user_id: result.value.userId,
                    role_created: result.value.roleCreated,
                });
            }

            switch (result.reasonCode) {
                case 'assignment-already-exists':
                case 'principal-unavailable':
                case 'scope-unavailable':
                case 'role-conflict':
                    return sendJson(reply, 409, { error: result.reasonCode });
                case 'actor-not-authorized':
                    return sendJson(reply, 403, { error: 'forbidden' });
                default:
                    return sendJson(reply, 404, NOT_FOUND_BODY);
            }
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    /**
     * Numbered page (ADR-029) of every platform-operator binding, active and revoked, oldest first (ADR-071). A
     * read needs an active operator but no strictly fresh proof. Items carry the User id, the binding and User
     * statuses and the binding dates, never the external identity. Only `page` and `page_size` are accepted.
     */
    @Get('operators')
    @RequirePlatformOperator({ requireRecentProof: false })
    @ApiContract(operatorAdministrationContracts.listOperators)
    listOperators(@Req() request: HttpRequest, @Res() reply: HttpReply): HttpReply {
        const page = readNumberedPageQuery(request.query);

        if (page === undefined) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        if (this.operatorLister === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        try {
            return sendJson(reply, 200, this.operatorLister.execute(page));
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    /**
     * Makes a User a platform operator (ADR-067). No body; idempotent: `204` also when the User already is one.
     * A reactivated binding revives no old session. A suspended or deleted User is `409 user-unavailable`; an unknown
     * or malformed User id is `404`; `403` if the caller's authority was lost between guard and use case.
     */
    @Put('users/:userId/operator-binding')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorAdministrationContracts.grantOperatorBinding)
    grantOperatorBinding(
        @Param('userId') userId: string,
        @AuthorizedPlatformOperator() operator: AuthorizedPlatformOperatorPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.changeOperatorBinding('grantOperator', userId, operator, reply);
    }

    /**
     * Removes the platform-operator binding of a User (ADR-067), revoking their operator sessions. No body;
     * idempotent: `204` also for a User who is not an operator. Revoking the last usable operator, oneself included,
     * is `409 last-platform-operator`; an unknown or malformed User id is `404`.
     */
    @Delete('users/:userId/operator-binding')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorAdministrationContracts.revokeOperatorBinding)
    revokeOperatorBinding(
        @Param('userId') userId: string,
        @AuthorizedPlatformOperator() operator: AuthorizedPlatformOperatorPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.changeOperatorBinding('revokeOperator', userId, operator, reply);
    }

    /**
     * Imports one business-BC permission catalog revision (ADR-072). The JSON body is the whole manifest
     * `{catalogNamespace, catalogVersion, resourceIdentifier, permissionIds}`; the use case validates it after
     * authorizing the operator. `201` for a new catalog, `200` when the revision advanced or is unchanged, with the
     * revision and the added and removed PermissionIds. `400 invalid-manifest`, `409 revision-stale` for an older or
     * conflicting revision and `409 catalog-conflict` for a rebound resource or a removal of a PermissionId a role
     * still references; `403` when the caller is not an authorized operator.
     */
    @Post('permission-catalogs')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorAdministrationContracts.importPermissionCatalog)
    importPermissionCatalog(
        @Req() request: HttpRequest,
        @AuthorizedPlatformOperator() operator: AuthorizedPlatformOperatorPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        if (!hasJsonContentType(request)) {
            return sendJson(reply, 415, { error: 'unsupported-media-type' });
        }

        if (operator === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (this.catalogImporter === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        try {
            const result = this.catalogImporter.execute({
                manifest: request.body,
                authenticatedOperator: operator,
                origin: 'http',
            });

            if (result.status === 'completed') {
                const change = result.value;

                return sendJson(reply, change.change === 'created' ? 201 : 200, {
                    catalog_namespace: change.catalogNamespace,
                    revision: toRevisionBody(change.revision),
                    change: change.change,
                    added_permission_ids: change.addedPermissionIds,
                    removed_permission_ids: change.removedPermissionIds,
                });
            }

            switch (result.reasonCode) {
                case 'schema-rejected':
                    return sendJson(reply, 400, { error: 'invalid-manifest' });
                case 'revision-stale':
                    return sendJson(reply, 409, { error: 'revision-stale' });
                case 'invalid-command':
                    return sendJson(reply, 409, { error: 'catalog-conflict' });
                default:
                    return sendJson(reply, 403, { error: 'forbidden' });
            }
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    /**
     * Replaces one customer's complete approval of a catalog (ADR-072). The body is exactly
     * `{"expected_revision": {"catalog_version", "manifest_sha256"}, "permission_ids": [...]}`: the revision the
     * operator reviewed, and the full set of PermissionIds the customer's machine scopes may use (empty allowed).
     * `201` when the approval is created, `200` when it is replaced or unchanged. The approver must differ from the
     * operator who imported the revision (`403`); `409 revision-not-imported` if the catalog moved; `409
     * invalid-command` for an unknown customer or PermissionIds outside the catalog; `404` for an unknown catalog or
     * a malformed path.
     */
    @Put('customers/:customerId/permission-catalogs/:catalogNamespace/approval')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorAdministrationContracts.approvePermissionCatalog)
    approvePermissionCatalog(
        @Param('customerId') customerId: string,
        @Param('catalogNamespace') catalogNamespace: string,
        @Req() request: HttpRequest,
        @AuthorizedPlatformOperator() operator: AuthorizedPlatformOperatorPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        if (!hasJsonContentType(request)) {
            return sendJson(reply, 415, { error: 'unsupported-media-type' });
        }

        const body = readCatalogApprovalBody(request.body);

        if (body === undefined) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        if (operator === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (this.catalogApprover === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        if (!isCatalogPath(customerId, catalogNamespace)) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = this.catalogApprover.execute({
                customerId,
                catalogNamespace,
                expectedRevision: body.expectedRevision,
                requestedPermissionIds: body.permissionIds,
                authenticatedOperator: operator,
                origin: 'http',
            });

            if (result.status === 'completed') {
                const approval = result.value;

                return sendJson(reply, approval.change === 'created' ? 201 : 200, {
                    catalog_namespace: approval.catalogNamespace,
                    customer_id: approval.customerId,
                    revision: toRevisionBody(approval.revision),
                    permission_ids: approval.permissionIds,
                    change: approval.change,
                });
            }

            switch (result.reasonCode) {
                case 'revision-not-imported':
                case 'invalid-command':
                    return sendJson(reply, 409, { error: result.reasonCode });
                case 'catalog-not-found':
                    return sendJson(reply, 404, NOT_FOUND_BODY);
                default:
                    return sendJson(reply, 403, { error: 'forbidden' });
            }
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    /**
     * Withdraws one catalog from one customer: its availability approval and every scope approval (ADR-072). No
     * body. `200` with the withdrawn PermissionIds; `409 role-references-remain` while a customer role still allows
     * or denies a PermissionId of the catalog (nothing is cascaded); `404` for an unknown catalog, a customer
     * without approval, or a malformed path. Machine tokens already issued keep their ceiling until they expire.
     */
    @Delete('customers/:customerId/permission-catalogs/:catalogNamespace/approval')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorAdministrationContracts.revokePermissionCatalogApproval)
    revokePermissionCatalogApproval(
        @Param('customerId') customerId: string,
        @Param('catalogNamespace') catalogNamespace: string,
        @AuthorizedPlatformOperator() operator: AuthorizedPlatformOperatorPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        if (operator === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (this.catalogRevoker === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        if (!isCatalogPath(customerId, catalogNamespace)) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = this.catalogRevoker.execute({
                customerId,
                catalogNamespace,
                authenticatedOperator: operator,
                origin: 'http',
            });

            if (result.status === 'completed') {
                const revocation = result.value;

                return sendJson(reply, 200, {
                    catalog_namespace: revocation.catalogNamespace,
                    customer_id: revocation.customerId,
                    revision: toRevisionBody(revocation.revision),
                    revoked_permission_ids: revocation.revokedPermissionIds,
                });
            }

            switch (result.reasonCode) {
                case 'role-references-remain':
                    return sendJson(reply, 409, { error: 'role-references-remain' });
                case 'operator-not-authorized':
                    return sendJson(reply, 403, { error: 'forbidden' });
                default:
                    return sendJson(reply, 404, NOT_FOUND_BODY);
            }
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    private changeOperatorBinding(
        change: 'grantOperator' | 'revokeOperator',
        userId: string,
        operator: AuthorizedPlatformOperatorPrincipal | undefined,
        reply: HttpReply
    ): HttpReply {
        if (operator === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (this.platformOperators === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        if (!USER_ID_PATTERN.test(userId)) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = this.platformOperators[change]({ userId, authenticatedOperator: operator, origin: 'http' });

            if (result.status === 'completed') {
                return reply.code(204).send();
            }

            switch (result.reasonCode) {
                case 'last-platform-operator':
                case 'user-unavailable':
                    return sendJson(reply, 409, { error: result.reasonCode });
                case 'actor-not-authorized':
                    return sendJson(reply, 403, { error: 'forbidden' });
                default:
                    return sendJson(reply, 404, NOT_FOUND_BODY);
            }
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }
}

const isCatalogPath = (customerId: string, catalogNamespace: string): boolean =>
    CustomerIdSchema.safeParse(customerId).success && SlugSchema.safeParse(catalogNamespace).success;

const toRevisionBody = (revision: Readonly<{ catalogVersion: number; manifestSha256: string }>) => ({
    catalog_version: revision.catalogVersion,
    manifest_sha256: revision.manifestSha256,
});

/**
 * Exactly `{expected_revision: {catalog_version, manifest_sha256}, permission_ids: string[]}` (the contract schema);
 * any other shape is rejected, never coerced. Whether the PermissionIds belong to the catalog is the use case's call.
 */
const readCatalogApprovalBody = (
    body: unknown
): Readonly<{
    expectedRevision: Readonly<{ catalogVersion: number; manifestSha256: string }>;
    permissionIds: readonly string[];
}> | undefined => {
    const parsed = CatalogApprovalBodySchema.safeParse(body);

    return parsed.success
        ? Object.freeze({
              expectedRevision: Object.freeze({
                  catalogVersion: parsed.data.expected_revision.catalog_version,
                  manifestSha256: parsed.data.expected_revision.manifest_sha256,
              }),
              permissionIds: Object.freeze([...parsed.data.permission_ids]),
          })
        : undefined;
};
