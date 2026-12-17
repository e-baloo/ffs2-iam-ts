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
import type { ListRoleAssignmentsService } from '../../../application/authorization/ListRoleAssignmentsService';
import type { ListCustomerRolesService } from '../../../application/authorization/ListCustomerRolesService';
import type { ReadCustomerRoleService } from '../../../application/authorization/ReadCustomerRoleService';
import type { ReadPermissionCatalogsService } from '../../../application/authorization/ReadPermissionCatalogsService';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { CustomerIdSchema } from '../../../domain/identifiers';
import { SlugSchema } from '../../../types/Slug';
import { UuidV7Schema } from '../../../types/UuidV7';
import { ApiContract } from '../../../contracts/http/HttpOperationContract';
import { operatorReadContracts } from '../../../contracts/http/OperatorReadHttpContract';
import { PlatformOperatorGuard, RequirePlatformOperator } from './PlatformOperatorGuard';
import {
    NOT_FOUND_BODY,
    UNAVAILABLE_BODY,
    readNumberedPageQuery,
    sendJson,
    type HttpReply,
    type HttpRequest,
} from './HumanHttpSupport';

/**
 * Platform-operator reads of catalogs, customer approvals and customer roles (ADR-074). An active operator is all a
 * read needs, so the guard does not require strictly fresh proof; anyone else authenticated gets the generic `404`.
 * Targets come from the path (the operator token has no customer). Every collection is a numbered page (ADR-029:
 * only `page` and `page_size`, anything else is `400`), reads write no audit event, and a missing, malformed or
 * foreign target is one and the same `404`. An unknown customer has empty lists rather than a `404`.
 */
@Controller('operator')
@UseGuards(PlatformOperatorGuard)
export class OperatorReadController {
    constructor(
        @Inject(IAM_DI_TOKENS.PERMISSION_CATALOG_READER)
        private readonly catalogs: ReadPermissionCatalogsService,
        @Inject(IAM_DI_TOKENS.CUSTOMER_ROLE_LISTER)
        private readonly roles: ListCustomerRolesService,
        @Inject(IAM_DI_TOKENS.CUSTOMER_ROLE_READER)
        private readonly roleReader: ReadCustomerRoleService,
        @Inject(IAM_DI_TOKENS.ROLE_ASSIGNMENT_LISTER)
        private readonly assignments: ListRoleAssignmentsService
    ) {}

    /** Imported catalogs ordered by namespace, without their PermissionIds. */
    @Get('permission-catalogs')
    @RequirePlatformOperator({ requireRecentProof: false })
    @ApiContract(operatorReadContracts.listCatalogs)
    listCatalogs(@Req() request: HttpRequest, @Res() reply: HttpReply): HttpReply {
        return this.page(request, reply, page => this.catalogs.listCatalogs(page));
    }

    @Get('permission-catalogs/:catalogNamespace')
    @RequirePlatformOperator({ requireRecentProof: false })
    @ApiContract(operatorReadContracts.getCatalog)
    getCatalog(@Param('catalogNamespace') catalogNamespace: string, @Res() reply: HttpReply): HttpReply {
        return this.one(reply, isNamespace(catalogNamespace), () => this.catalogs.getCatalog(catalogNamespace));
    }

    /** The PermissionIds of one imported catalog, as a page ordered by PermissionId. */
    @Get('permission-catalogs/:catalogNamespace/permissions')
    @RequirePlatformOperator({ requireRecentProof: false })
    @ApiContract(operatorReadContracts.listCatalogPermissions)
    listCatalogPermissions(
        @Param('catalogNamespace') catalogNamespace: string,
        @Req() request: HttpRequest,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.page(
            request,
            reply,
            page => this.catalogs.listCatalogPermissions(catalogNamespace, page),
            isNamespace(catalogNamespace)
        );
    }

    /** Catalogs approved for one customer, with the current catalog revision to compare against before re-approving. */
    @Get('customers/:customerId/permission-catalogs')
    @RequirePlatformOperator({ requireRecentProof: false })
    @ApiContract(operatorReadContracts.listCustomerApprovals)
    listCustomerApprovals(
        @Param('customerId') customerId: string,
        @Req() request: HttpRequest,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.page(request, reply, page => this.catalogs.listCustomerApprovals(customerId, page), isCustomerId(customerId));
    }

    @Get('customers/:customerId/permission-catalogs/:catalogNamespace/approval')
    @RequirePlatformOperator({ requireRecentProof: false })
    @ApiContract(operatorReadContracts.getCustomerApproval)
    getCustomerApproval(
        @Param('customerId') customerId: string,
        @Param('catalogNamespace') catalogNamespace: string,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.one(reply, isCustomerId(customerId) && isNamespace(catalogNamespace), () =>
            this.catalogs.getCustomerApproval(customerId, catalogNamespace)
        );
    }

    /** The scope PermissionIds a customer approved for one catalog, as a page ordered by PermissionId. */
    @Get('customers/:customerId/permission-catalogs/:catalogNamespace/approval/permissions')
    @RequirePlatformOperator({ requireRecentProof: false })
    @ApiContract(operatorReadContracts.listCustomerApprovalPermissions)
    listCustomerApprovalPermissions(
        @Param('customerId') customerId: string,
        @Param('catalogNamespace') catalogNamespace: string,
        @Req() request: HttpRequest,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.page(
            request,
            reply,
            page => this.catalogs.listCustomerApprovalPermissions(customerId, catalogNamespace, page),
            isCustomerId(customerId) && isNamespace(catalogNamespace)
        );
    }

    /** Customer-scoped roles of one customer (tenant-owned roles are read by id). */
    @Get('customers/:customerId/roles')
    @RequirePlatformOperator({ requireRecentProof: false })
    @ApiContract(operatorReadContracts.listRoles)
    listRoles(@Param('customerId') customerId: string, @Req() request: HttpRequest, @Res() reply: HttpReply): HttpReply {
        return this.page(request, reply, page => this.roles.execute({ customerId, ...page }), isCustomerId(customerId));
    }

    @Get('customers/:customerId/roles/:roleId')
    @RequirePlatformOperator({ requireRecentProof: false })
    @ApiContract(operatorReadContracts.getRole)
    getRole(@Param('customerId') customerId: string, @Param('roleId') roleId: string, @Res() reply: HttpReply): HttpReply {
        return this.one(reply, isCustomerId(customerId) && isRoleId(roleId), () =>
            this.roleReader.getRole({ customerId, roleId })
        );
    }

    @Get('customers/:customerId/roles/:roleId/permissions')
    @RequirePlatformOperator({ requireRecentProof: false })
    @ApiContract(operatorReadContracts.listRolePermissions)
    listRolePermissions(
        @Param('customerId') customerId: string,
        @Param('roleId') roleId: string,
        @Req() request: HttpRequest,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.page(
            request,
            reply,
            page => this.roleReader.listRolePermissions({ customerId, roleId, ...page }),
            isCustomerId(customerId) && isRoleId(roleId)
        );
    }

    @Get('customers/:customerId/roles/:roleId/assignments')
    @RequirePlatformOperator({ requireRecentProof: false })
    @ApiContract(operatorReadContracts.listRoleAssignments)
    listRoleAssignments(
        @Param('customerId') customerId: string,
        @Param('roleId') roleId: string,
        @Req() request: HttpRequest,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.page(
            request,
            reply,
            page => this.assignments.execute({ customerId, roleId, ...page }),
            isCustomerId(customerId) && isRoleId(roleId)
        );
    }

    /** A page read: an invalid query is `400` first, then a malformed path or an absent target is `404`. */
    private page(
        request: HttpRequest,
        reply: HttpReply,
        read: (page: NonNullable<ReturnType<typeof readNumberedPageQuery>>) => unknown,
        validPath = true
    ): HttpReply {
        const page = readNumberedPageQuery(request.query);

        return page === undefined
            ? sendJson(reply, 400, { error: 'invalid-request' })
            : this.one(reply, validPath, () => read(page));
    }

    private one(reply: HttpReply, validPath: boolean, read: () => unknown): HttpReply {
        if (!validPath) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = read();

            return result === undefined ? sendJson(reply, 404, NOT_FOUND_BODY) : sendJson(reply, 200, result);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }
}

const isNamespace = (value: string): boolean => SlugSchema.safeParse(value).success;
const isCustomerId = (value: string): boolean => CustomerIdSchema.safeParse(value).success;
const isRoleId = (value: string): boolean => UuidV7Schema.safeParse(value).success;
