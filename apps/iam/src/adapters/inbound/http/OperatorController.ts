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

import { Controller, Inject, Param, Post, Put, Req, Res, UseGuards } from '@nestjs/common';
import type { ProvisionCustomerIamAdminService } from '../../../application/authorization/ProvisionCustomerIamAdminService';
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
    readStatusBody,
    sendJson,
    type HttpReply,
    type HttpRequest,
} from './HumanHttpSupport';

/**
 * Platform-operator routes (ADR-064). The guard admits only an active platform operator with strictly fresh
 * (`PT5M`) proof, every route here being a sensitive effect; anyone else authenticated gets the generic `404` of
 * an unknown route. The target (User, customer) always comes from the path, never from the token, whose customer
 * is just the one the operator signed in through. The use cases re-derive operator authority and proof inside
 * their own transaction and write the audit evidence; this controller only maps their outcome to HTTP.
 */
@Controller('operator')
@UseGuards(PlatformOperatorGuard)
export class OperatorController {
    constructor(
        @Inject(IAM_DI_TOKENS.USER_STATUS_MANAGER) private readonly userStatuses: ManageUserStatusService | null,
        @Inject(IAM_DI_TOKENS.CUSTOMER_IAM_ADMIN_PROVISIONER)
        private readonly adminProvisioner: ProvisionCustomerIamAdminService | null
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
}
