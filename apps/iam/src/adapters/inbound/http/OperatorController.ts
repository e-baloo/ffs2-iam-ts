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
import type { ListPlatformOperatorsService } from '../../../application/authorization/ListPlatformOperatorsService';
import type { ManagePlatformOperatorService } from '../../../application/identities/ManagePlatformOperatorService';
import type { ManageUserStatusService } from '../../../application/identities/ManageUserStatusService';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { CustomerIdSchema } from '../../../domain/identifiers';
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
    readStatusBody,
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
        private readonly operatorLister: ListPlatformOperatorsService | null
    ) {}

    /**
     * Suspends or reactivates a User in every customer (ADR-062). The body is exactly
     * `{"status": "active" | "suspended"}`. Suspension revokes all the User's sessions; suspending the last usable
     * platform operator is `409 last-platform-operator`; a deleted User is `409 user-unavailable`; an unknown or
     * malformed User id is `404`. A User already in the requested status is still `204`.
     */
    @Put('users/:userId/status')
    @RequirePlatformOperator({ requireRecentProof: true })
    setUserStatus(
        @Param('userId') userId: string,
        @Req() request: HttpRequest,
        @AuthorizedPlatformOperator() operator: AuthorizedPlatformOperatorPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        if (!hasJsonContentType(request)) {
            return sendJson(reply, 415, { error: 'unsupported-media-type' });
        }

        const status = readStatusBody(request.body);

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
    revokeOperatorBinding(
        @Param('userId') userId: string,
        @AuthorizedPlatformOperator() operator: AuthorizedPlatformOperatorPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.changeOperatorBinding('revokeOperator', userId, operator, reply);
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
