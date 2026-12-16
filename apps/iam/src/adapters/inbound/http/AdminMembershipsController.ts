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

import { Controller, Get, Inject, Param, Req, Res, UseGuards } from '@nestjs/common';
import type { ListMembershipsService } from '../../../application/authorization/ListMembershipsService';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { IAM_ADMINISTRATIVE_PERMISSIONS } from '../../../domain/authorization/IamAdministrativePermissions';
import {
    AuthorizedCustomer,
    CustomerOperationGuard,
    RequireCustomerOperation,
    type AuthorizedCustomerPrincipal,
} from './CustomerOperationGuard';
import {
    NOT_FOUND_BODY,
    UNAVAILABLE_BODY,
    readNumberedPageQuery,
    sendJson,
    type HttpReply,
    type HttpRequest,
} from './HumanHttpSupport';

/**
 * Membership reads for the session customer, behind the Bearer guard and `bc-iam:membership.read` at customer
 * scope. Both routes read the caller's own customer only: the customer comes from the token, and a tenant is
 * looked up inside it, so a tenant of another customer is indistinguishable from a missing one. Users appear by
 * internal id only; no external identity is exposed.
 */
@Controller('admin')
@UseGuards(CustomerOperationGuard)
export class AdminMembershipsController {
    constructor(@Inject(IAM_DI_TOKENS.CUSTOMER_MEMBERSHIP_LISTER) private readonly memberships: ListMembershipsService) {}

    @Get('memberships')
    @RequireCustomerOperation({ permissionId: IAM_ADMINISTRATIVE_PERMISSIONS.membershipRead, target: { kind: 'customer' } })
    listCustomerMemberships(
        @Req() request: HttpRequest,
        @AuthorizedCustomer() principal: AuthorizedCustomerPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        const page = readNumberedPageQuery(request.query);

        if (page === undefined) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        if (principal === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        try {
            return sendJson(reply, 200, this.memberships.listCustomerMemberships({ customerId: principal.customerId, ...page }));
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    @Get('tenants/:tenantId/memberships')
    @RequireCustomerOperation({ permissionId: IAM_ADMINISTRATIVE_PERMISSIONS.membershipRead, target: { kind: 'customer' } })
    listTenantMemberships(
        @Param('tenantId') tenantId: string,
        @Req() request: HttpRequest,
        @AuthorizedCustomer() principal: AuthorizedCustomerPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        const page = readNumberedPageQuery(request.query);

        if (page === undefined) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        if (principal === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        try {
            const result = this.memberships.listTenantMemberships({ customerId: principal.customerId, tenantId, ...page });

            return result === undefined ? sendJson(reply, 404, NOT_FOUND_BODY) : sendJson(reply, 200, result);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }
}
