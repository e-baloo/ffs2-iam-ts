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

import { Controller, Get, Inject, Param, Put, Req, Res, UseGuards } from '@nestjs/common';
import { adminMembershipContracts, MembershipLabelBodySchema, MembershipStatusBodySchema } from '../../../contracts/http/CustomerAdministrationHttpContract';
import { ApiContract } from '../../../contracts/http/HttpOperationContract';
import type { ListMembershipsService } from '../../../application/authorization/ListMembershipsService';
import type { SetMembershipStatusService } from '../../../application/memberships/SetMembershipStatusService';
import type { SetMembershipDisplayLabelService } from '../../../application/memberships/SetMembershipDisplayLabelService';
import { parseMembershipDisplayLabel, parseMembershipSearchQuery } from '../../../domain/memberships';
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
    USER_ID_PATTERN,
    hasJsonContentType,
    readNumberedPageQuery,
    readQuery,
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
    constructor(
        @Inject(IAM_DI_TOKENS.CUSTOMER_MEMBERSHIP_LISTER) private readonly memberships: ListMembershipsService,
        @Inject(IAM_DI_TOKENS.MEMBERSHIP_LABEL_SETTER) private readonly labels: SetMembershipDisplayLabelService,
        @Inject(IAM_DI_TOKENS.MEMBERSHIP_STATUS_SETTER) private readonly statuses: SetMembershipStatusService
    ) {}

    @Get('memberships')
    @ApiContract(adminMembershipContracts.listCustomerMemberships)
    @RequireCustomerOperation({ permissionId: IAM_ADMINISTRATIVE_PERMISSIONS.membershipRead, target: { kind: 'customer' } })
    listCustomerMemberships(
        @Req() request: HttpRequest,
        @AuthorizedCustomer() principal: AuthorizedCustomerPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        const query = readMembershipQuery(request.query);

        if (query === undefined) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        if (principal === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        try {
            return sendJson(reply, 200, this.memberships.listCustomerMemberships({ customerId: principal.customerId, ...query }));
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    @Get('tenants/:tenantId/memberships')
    @ApiContract(adminMembershipContracts.listTenantMemberships)
    @RequireCustomerOperation({ permissionId: IAM_ADMINISTRATIVE_PERMISSIONS.membershipRead, target: { kind: 'customer' } })
    listTenantMemberships(
        @Param('tenantId') tenantId: string,
        @Req() request: HttpRequest,
        @AuthorizedCustomer() principal: AuthorizedCustomerPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        const query = readMembershipQuery(request.query);

        if (query === undefined) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        if (principal === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        try {
            const result = this.memberships.listTenantMemberships({ customerId: principal.customerId, tenantId, ...query });

            return result === undefined ? sendJson(reply, 404, NOT_FOUND_BODY) : sendJson(reply, 200, result);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    /**
     * Replaces, or with `null` clears, the display label this customer gives one of its members. Ordinary
     * management mutation (strong session and RBAC, no extra recent-proof rule). The body is exactly
     * `{"label": string | null}`. A User who is not a member of the token's customer is the same `404` as an
     * unknown one; an unchanged label is still `204`.
     */
    @Put('memberships/:userId/label')
    @ApiContract(adminMembershipContracts.setMembershipLabel)
    @RequireCustomerOperation({ permissionId: IAM_ADMINISTRATIVE_PERMISSIONS.membershipWrite, target: { kind: 'customer' } })
    setMembershipLabel(
        @Param('userId') userId: string,
        @Req() request: HttpRequest,
        @AuthorizedCustomer() principal: AuthorizedCustomerPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        if (!hasJsonContentType(request)) {
            return sendJson(reply, 415, { error: 'unsupported-media-type' });
        }

        const label = readLabelBody(request.body);

        if (label === undefined) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        if (principal === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (!USER_ID_PATTERN.test(userId)) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = this.labels.execute({
                customerId: principal.customerId,
                userId,
                label,
                auditContext: { origin: 'http', actor: { kind: 'user', id: principal.userId } },
            });

            return result.status === 'completed' ? reply.code(204).send() : sendJson(reply, 404, NOT_FOUND_BODY);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    /**
     * Suspends or reactivates a member of the caller's customer (ADR-061). Suspending an administrator is an
     * effective administrator removal, so the route requires `bc-iam:membership.write` and proof younger than five
     * minutes (otherwise `403 recent-proof-required`), for both directions. The body is exactly
     * `{"status": "active" | "suspended"}`. Suspension revokes that User's sessions in this customer; suspending
     * the customer's last active administrator is `409 last-administrator`. A User who is not a member is the same
     * `404` as an unknown one; a member already in the requested status is still `204`.
     */
    @Put('memberships/:userId/status')
    @ApiContract(adminMembershipContracts.setMembershipStatus)
    @RequireCustomerOperation({
        permissionId: IAM_ADMINISTRATIVE_PERMISSIONS.membershipWrite,
        target: { kind: 'customer' },
        requireRecentProof: true,
    })
    setMembershipStatus(
        @Param('userId') userId: string,
        @Req() request: HttpRequest,
        @AuthorizedCustomer() principal: AuthorizedCustomerPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        if (!hasJsonContentType(request)) {
            return sendJson(reply, 415, { error: 'unsupported-media-type' });
        }

        const parsedStatus = MembershipStatusBodySchema.safeParse(request.body);

        if (!parsedStatus.success) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        if (principal === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (!USER_ID_PATTERN.test(userId)) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = this.statuses.execute({
                customerId: principal.customerId,
                userId,
                status: parsedStatus.data.status,
                auditContext: { origin: 'http', actor: { kind: 'user', id: principal.userId } },
            });

            if (result.status === 'completed') {
                return reply.code(204).send();
            }

            return result.reasonCode === 'last-administrator'
                ? sendJson(reply, 409, { error: 'last-administrator' })
                : sendJson(reply, 404, NOT_FOUND_BODY);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }
}

/** ADR-029 paging plus the optional plain-text label search `q`; anything else, or an invalid `q`, is `undefined`. */
const readMembershipQuery = (
    query: unknown
): Readonly<{ page?: number; page_size?: number; q?: string }> | undefined => {
    const { q, ...paging } = readQuery(query) ?? {};
    const page = readNumberedPageQuery(paging);

    if (page === undefined) {
        return undefined;
    }

    if (q === undefined) {
        return page;
    }

    try {
        parseMembershipSearchQuery(q);
    } catch {
        return undefined;
    }

    return Object.freeze({ ...page, q: q as string });
};

/** `string | null` for exactly `{label}` with a valid label; `undefined` for any other body (reject, never coerce). */
const readLabelBody = (body: unknown): string | null | undefined => {
    const shape = MembershipLabelBodySchema.safeParse(body);

    if (!shape.success) {
        return undefined;
    }

    if (shape.data.label === null) {
        return null;
    }

    try {
        return parseMembershipDisplayLabel(shape.data.label);
    } catch {
        return undefined;
    }
};
