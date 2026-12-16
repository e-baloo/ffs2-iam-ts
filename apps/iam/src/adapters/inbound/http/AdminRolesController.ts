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

import { Controller, Get, Inject, Req, Res, UseGuards } from '@nestjs/common';
import type { ListCustomerRolesService } from '../../../application/authorization/ListCustomerRolesService';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { IAM_ADMINISTRATIVE_PERMISSIONS } from '../../../domain/authorization/IamAdministrativePermissions';
import {
    AuthorizedCustomer,
    CustomerOperationGuard,
    RequireCustomerOperation,
    type AuthorizedCustomerPrincipal,
} from './CustomerOperationGuard';
import {
    UNAVAILABLE_BODY,
    readNumberedPageQuery,
    sendJson,
    type HttpReply,
    type HttpRequest,
} from './HumanHttpSupport';

/**
 * Administrative reads of the session customer's own IAM state, behind the Bearer guard: only a holder of
 * `bc-iam:role.read` in that customer passes, and the customer always comes from the token, never the request.
 * Reads need no Origin check (a Bearer header is not an ambient credential).
 */
@Controller('admin/roles')
@UseGuards(CustomerOperationGuard)
export class AdminRolesController {
    constructor(@Inject(IAM_DI_TOKENS.CUSTOMER_ROLE_LISTER) private readonly roles: ListCustomerRolesService) {}

    /** Numbered page (ADR-029) of the customer-scoped roles of the caller's customer. */
    @Get()
    @RequireCustomerOperation({ permissionId: IAM_ADMINISTRATIVE_PERMISSIONS.roleRead, target: { kind: 'customer' } })
    list(
        @Req() request: HttpRequest,
        @AuthorizedCustomer() principal: AuthorizedCustomerPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        const page = readNumberedPageQuery(request.query);

        if (page === undefined) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        if (principal === undefined) {
            // The guard always attaches the principal; never answer without it.
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        try {
            return sendJson(reply, 200, this.roles.execute({ customerId: principal.customerId, ...page }));
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }
}
