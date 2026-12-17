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

import { Controller, Delete, Get, Inject, Param, Put, Req, Res, UseGuards } from '@nestjs/common';
import { adminRoleContracts } from '../../../contracts/http/CustomerAdministrationHttpContract';
import { ROLE_ID_PATTERN } from '../../../contracts/http/CommonHttpContract';
import { ApiContract } from '../../../contracts/http/HttpOperationContract';
import type { AssignUserRoleService } from '../../../application/authorization/AssignUserRoleService';
import type { RemoveUserRoleAssignmentService } from '../../../application/authorization/RemoveUserRoleAssignmentService';
import type { ReadCustomerRoleService } from '../../../application/authorization/ReadCustomerRoleService';
import type { ListRoleAssignmentsService } from '../../../application/authorization/ListRoleAssignmentsService';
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
    NOT_FOUND_BODY,
    UNAVAILABLE_BODY,
    USER_ID_PATTERN,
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
    constructor(
        @Inject(IAM_DI_TOKENS.CUSTOMER_ROLE_LISTER) private readonly roles: ListCustomerRolesService,
        @Inject(IAM_DI_TOKENS.ROLE_ASSIGNMENT_LISTER) private readonly assignments: ListRoleAssignmentsService,
        @Inject(IAM_DI_TOKENS.CUSTOMER_ROLE_READER) private readonly roleReader: ReadCustomerRoleService,
        @Inject(IAM_DI_TOKENS.USER_ROLE_ASSIGNMENT_REMOVER) private readonly assignmentRemover: RemoveUserRoleAssignmentService,
        @Inject(IAM_DI_TOKENS.USER_ROLE_ASSIGNER) private readonly assigner: AssignUserRoleService
    ) {}

    /** Numbered page (ADR-029) of the customer-scoped roles of the caller's customer. */
    @Get()
    @ApiContract(adminRoleContracts.listRoles)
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

    /** One role of the caller's customer with its owner scope and rule counts; its rules are a separate page. */
    @Get(':roleId')
    @ApiContract(adminRoleContracts.getRole)
    @RequireCustomerOperation({ permissionId: IAM_ADMINISTRATIVE_PERMISSIONS.roleRead, target: { kind: 'customer' } })
    getRole(
        @Param('roleId') roleId: string,
        @AuthorizedCustomer() principal: AuthorizedCustomerPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        if (principal === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (!ROLE_ID_PATTERN.test(roleId)) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const role = this.roleReader.getRole({ customerId: principal.customerId, roleId });

            return role === undefined ? sendJson(reply, 404, NOT_FOUND_BODY) : sendJson(reply, 200, role);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    /** Numbered page of a role's exact allow/deny rules, ordered by PermissionId; same ownership rule as the detail. */
    @Get(':roleId/permissions')
    @ApiContract(adminRoleContracts.listRolePermissions)
    @RequireCustomerOperation({ permissionId: IAM_ADMINISTRATIVE_PERMISSIONS.roleRead, target: { kind: 'customer' } })
    listPermissions(
        @Param('roleId') roleId: string,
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

        if (!ROLE_ID_PATTERN.test(roleId)) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = this.roleReader.listRolePermissions({ customerId: principal.customerId, roleId, ...page });

            return result === undefined ? sendJson(reply, 404, NOT_FOUND_BODY) : sendJson(reply, 200, result);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    /**
     * Numbered page of the Users and machine principals holding a role. A role that is missing, malformed or owned
     * by another customer (or the platform) is one and the same `404`, so role ids cannot be probed across customers.
     */
    @Get(':roleId/assignments')
    @ApiContract(adminRoleContracts.listRoleAssignments)
    @RequireCustomerOperation({ permissionId: IAM_ADMINISTRATIVE_PERMISSIONS.assignmentRead, target: { kind: 'customer' } })
    listAssignments(
        @Param('roleId') roleId: string,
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

        if (!ROLE_ID_PATTERN.test(roleId)) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = this.assignments.execute({ customerId: principal.customerId, roleId, ...page });

            return result === undefined ? sendJson(reply, 404, NOT_FOUND_BODY) : sendJson(reply, 200, result);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    /**
     * Removes one User from a role of the caller's customer. Assignment changes are a sensitive effect: the guard
     * requires `bc-iam:assignment.write` and phishing-resistant proof younger than five minutes (otherwise
     * `403 recent-proof-required`). Removing the customer's last active administrator is `409 last-administrator`;
     * a role or assignment that is missing, malformed or owned by another customer is one and the same `404`.
     */
    @Delete(':roleId/assignments/users/:userId')
    @ApiContract(adminRoleContracts.removeUserAssignment)
    @RequireCustomerOperation({
        permissionId: IAM_ADMINISTRATIVE_PERMISSIONS.assignmentWrite,
        target: { kind: 'customer' },
        requireRecentProof: true,
    })
    removeUserAssignment(
        @Param('roleId') roleId: string,
        @Param('userId') userId: string,
        @AuthorizedCustomer() principal: AuthorizedCustomerPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        if (principal === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (!ROLE_ID_PATTERN.test(roleId) || !USER_ID_PATTERN.test(userId)) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = this.assignmentRemover.execute({
                customerId: principal.customerId,
                roleId,
                userId,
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

    /**
     * Gives one User of the caller's customer a role of that customer (ADR-060), idempotently: `204` whether the
     * assignment was added or already existed. Same guard as the removal: `bc-iam:assignment.write` and proof
     * younger than five minutes. A role that is missing, malformed, foreign or the platform's, and a User who is
     * unknown or not a member of the customer, are one and the same `404`. A member who cannot receive the role is
     * `409 principal-unavailable` (suspended User) or `409 scope-unavailable` (suspended membership, inactive customer
     * or tenant, or no tenant membership for a tenant role). The request has no body: nothing but the path decides.
     */
    @Put(':roleId/assignments/users/:userId')
    @ApiContract(adminRoleContracts.assignUser)
    @RequireCustomerOperation({
        permissionId: IAM_ADMINISTRATIVE_PERMISSIONS.assignmentWrite,
        target: { kind: 'customer' },
        requireRecentProof: true,
    })
    assignUser(
        @Param('roleId') roleId: string,
        @Param('userId') userId: string,
        @AuthorizedCustomer() principal: AuthorizedCustomerPrincipal | undefined,
        @Res() reply: HttpReply
    ): HttpReply {
        if (principal === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (!ROLE_ID_PATTERN.test(roleId) || !USER_ID_PATTERN.test(userId)) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = this.assigner.execute({
                customerId: principal.customerId,
                roleId,
                userId,
                auditContext: { origin: 'http', actor: { kind: 'user', id: principal.userId } },
            });

            if (result.status === 'completed') {
                return reply.code(204).send();
            }

            return result.reasonCode === 'principal-unavailable' || result.reasonCode === 'scope-unavailable'
                ? sendJson(reply, 409, { error: result.reasonCode })
                : sendJson(reply, 404, NOT_FOUND_BODY);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }
}

