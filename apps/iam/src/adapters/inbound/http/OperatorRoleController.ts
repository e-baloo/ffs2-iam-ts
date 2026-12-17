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

import { Controller, Delete, Inject, Param, Post, Put, Req, Res, UseGuards } from '@nestjs/common';
import type {
    ManageRoleAssignmentsService,
    RoleAssignmentPrincipalCommand,
} from '../../../application/authorization/ManageRoleAssignmentsService';
import type { ManageRolePermissionsService } from '../../../application/authorization/ManageRolePermissionsService';
import type { ManageRolesService } from '../../../application/authorization/ManageRolesService';
import type { RoleOwnerScopeCommand } from '../../../application/authorization/RoleManagementSupport';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { isValidPermissionId } from '../../../domain/authorization/PermissionSelector';
import { CustomerIdSchema, ServicePrincipalIdSchema, TenantIdSchema } from '../../../domain/identifiers';
import { UuidV7Schema } from '../../../types/UuidV7';
import { ApiContract } from '../../../contracts/http/HttpOperationContract';
import { CreateRoleBodySchema, operatorRoleContracts } from '../../../contracts/http/OperatorRoleHttpContract';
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
    sendJson,
    type HttpReply,
    type HttpRequest,
} from './HumanHttpSupport';

type Operator = AuthorizedPlatformOperatorPrincipal | undefined;
type DeniedResult = Readonly<{ status: 'denied'; reasonCode: string }>;
type Outcome = Readonly<{ status: 'completed' }> | DeniedResult;

/**
 * Platform-operator role-management routes (ADR-073). Same guard as the rest of `/operator`: an active operator
 * with strictly fresh (`PT5M`) proof, anyone else authenticated getting the generic `404`. Every target comes from
 * the path (the global operator token carries no customer); the use cases re-derive authority and proof inside
 * their transaction and write the audit evidence, so this controller only validates shapes and maps outcomes:
 * `404` for an absent role or relation or a malformed path id, `403` for lost authority, `409` with the use case's
 * reason code for any other refusal, `503` without detail on failure or when a use case is not configured.
 */
@Controller('operator')
@UseGuards(PlatformOperatorGuard)
export class OperatorRoleController {
    constructor(
        @Inject(IAM_DI_TOKENS.ROLE_MANAGER)
        private readonly roles: ManageRolesService | null,
        @Inject(IAM_DI_TOKENS.ROLE_PERMISSION_MANAGER)
        private readonly rolePermissions: ManageRolePermissionsService | null,
        @Inject(IAM_DI_TOKENS.ROLE_ASSIGNMENT_MANAGER)
        private readonly roleAssignments: ManageRoleAssignmentsService | null
    ) {}

    /** Creates an empty customer-owned role; the body is exactly `{"name": string}`. `201 {role_id}`. */
    @Post('customers/:customerId/roles')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorRoleContracts.createCustomerRole)
    createCustomerRole(
        @Param('customerId') customerId: string,
        @Req() request: HttpRequest,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return CustomerIdSchema.safeParse(customerId).success
            ? this.createRole({ kind: 'customer', customerId }, request, operator, reply)
            : sendJson(reply, 404, NOT_FOUND_BODY);
    }

    /** Creates an empty tenant-owned role (same body and answers as the customer-owned one). */
    @Post('customers/:customerId/tenants/:tenantId/roles')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorRoleContracts.createTenantRole)
    createTenantRole(
        @Param('customerId') customerId: string,
        @Param('tenantId') tenantId: string,
        @Req() request: HttpRequest,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return CustomerIdSchema.safeParse(customerId).success && TenantIdSchema.safeParse(tenantId).success
            ? this.createRole({ kind: 'tenant', customerId, tenantId }, request, operator, reply)
            : sendJson(reply, 404, NOT_FOUND_BODY);
    }

    /** Deletes an empty role (no permission, deny or assignment left): `204`; a role that is not empty is `409`. */
    @Delete('roles/:roleId')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorRoleContracts.deleteRole)
    deleteRole(
        @Param('roleId') roleId: string,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.run(reply, operator, this.roles, roleId, (service, authenticatedOperator) =>
            service.deleteRole({ roleId, authenticatedOperator, origin: 'http' })
        );
    }

    /** Allows one exact PermissionId on a role (imported and approved for its customer): `204`. */
    @Put('roles/:roleId/permissions/:permissionId')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorRoleContracts.addPermission)
    addPermission(
        @Param('roleId') roleId: string,
        @Param('permissionId') permissionId: string,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.run(
            reply,
            operator,
            this.rolePermissions,
            roleId,
            (service, authenticatedOperator) =>
                service.addPermission({
                    roleId,
                    permissionId,
                    authenticatedOperator,
                    origin: 'http',
                }),
            permissionId
        );
    }

    @Delete('roles/:roleId/permissions/:permissionId')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorRoleContracts.removePermission)
    removePermission(
        @Param('roleId') roleId: string,
        @Param('permissionId') permissionId: string,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.run(
            reply,
            operator,
            this.rolePermissions,
            roleId,
            (service, authenticatedOperator) =>
                service.removePermission({
                    roleId,
                    permissionId,
                    authenticatedOperator,
                    origin: 'http',
                }),
            permissionId
        );
    }

    /** Attaches an exact Deny rule to a role (the PermissionId only has to be imported): `204`. */
    @Put('roles/:roleId/denies/:permissionId')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorRoleContracts.addDeny)
    addDeny(
        @Param('roleId') roleId: string,
        @Param('permissionId') permissionId: string,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.run(
            reply,
            operator,
            this.rolePermissions,
            roleId,
            (service, authenticatedOperator) =>
                service.addDeny({
                    roleId,
                    permissionId,
                    authenticatedOperator,
                    origin: 'http',
                }),
            permissionId
        );
    }

    @Delete('roles/:roleId/denies/:permissionId')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorRoleContracts.removeDeny)
    removeDeny(
        @Param('roleId') roleId: string,
        @Param('permissionId') permissionId: string,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.run(
            reply,
            operator,
            this.rolePermissions,
            roleId,
            (service, authenticatedOperator) =>
                service.removeDeny({
                    roleId,
                    permissionId,
                    authenticatedOperator,
                    origin: 'http',
                }),
            permissionId
        );
    }

    /** Assigns a role to an active User inside the role's owner scope: `204`; a repeat is `409 assignment-already-exists`. */
    @Put('roles/:roleId/users/:userId')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorRoleContracts.assignRoleToUser)
    assignRoleToUser(
        @Param('roleId') roleId: string,
        @Param('userId') userId: string,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.changeAssignment(
            'assignRole',
            roleId,
            USER_ID_PATTERN.test(userId) ? { kind: 'user', userId } : undefined,
            operator,
            reply
        );
    }

    @Delete('roles/:roleId/users/:userId')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorRoleContracts.unassignRoleFromUser)
    unassignRoleFromUser(
        @Param('roleId') roleId: string,
        @Param('userId') userId: string,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.changeAssignment(
            'unassignRole',
            roleId,
            USER_ID_PATTERN.test(userId) ? { kind: 'user', userId } : undefined,
            operator,
            reply
        );
    }

    /** Assigns a role to an active machine principal of the role's customer: `204`. */
    @Put('roles/:roleId/machine-principals/:servicePrincipalId')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorRoleContracts.assignRoleToMachinePrincipal)
    assignRoleToMachinePrincipal(
        @Param('roleId') roleId: string,
        @Param('servicePrincipalId') servicePrincipalId: string,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.changeAssignment('assignRole', roleId, machinePrincipal(servicePrincipalId), operator, reply);
    }

    @Delete('roles/:roleId/machine-principals/:servicePrincipalId')
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract(operatorRoleContracts.unassignRoleFromMachinePrincipal)
    unassignRoleFromMachinePrincipal(
        @Param('roleId') roleId: string,
        @Param('servicePrincipalId') servicePrincipalId: string,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.changeAssignment('unassignRole', roleId, machinePrincipal(servicePrincipalId), operator, reply);
    }

    private createRole(ownerScope: RoleOwnerScopeCommand, request: HttpRequest, operator: Operator, reply: HttpReply): HttpReply {
        if (!hasJsonContentType(request)) {
            return sendJson(reply, 415, { error: 'unsupported-media-type' });
        }

        const body = CreateRoleBodySchema.safeParse(request.body);

        if (!body.success) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        const name = body.data.name;

        if (operator === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (this.roles === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        try {
            const result = this.roles.createRole({
                name,
                ownerScope,
                authenticatedOperator: operator,
                origin: 'http',
            });

            if (result.status === 'completed') {
                return sendJson(reply, 201, { role_id: result.value.roleId });
            }

            // An invalid command here can only be a rejected name (reserved or malformed): the scope came from the path.
            return result.reasonCode === 'invalid-command'
                ? sendJson(reply, 400, { error: 'invalid-request' })
                : sendDenied(reply, result);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    private changeAssignment(
        change: 'assignRole' | 'unassignRole',
        roleId: string,
        principal: RoleAssignmentPrincipalCommand | undefined,
        operator: Operator,
        reply: HttpReply
    ): HttpReply {
        return principal === undefined
            ? this.run(reply, operator, this.roleAssignments, undefined, () => ({
                  status: 'denied',
                  reasonCode: 'role-not-found',
              }))
            : this.run(reply, operator, this.roleAssignments, roleId, (service, authenticatedOperator) =>
                  service[change]({
                      roleId,
                      principal,
                      authenticatedOperator,
                      origin: 'http',
                  })
              );
    }

    /**
     * Shared tail of the bodyless routes: validates the path ids (a malformed one is the generic `404`), requires an
     * authorized operator and a configured use case, then maps the outcome. The use case runs only for valid ids.
     */
    private run<TService>(
        reply: HttpReply,
        operator: Operator,
        service: TService | null,
        roleId: string | undefined,
        invoke: (service: TService, authenticatedOperator: AuthorizedPlatformOperatorPrincipal) => Outcome,
        permissionId?: string
    ): HttpReply {
        if (operator === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (service === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        if (
            roleId === undefined ||
            !UuidV7Schema.safeParse(roleId).success ||
            (permissionId !== undefined && !isValidPermissionId(permissionId))
        ) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = invoke(service, operator);

            return result.status === 'completed' ? reply.code(204).send() : sendDenied(reply, result);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }
}

const NOT_FOUND_REASONS: ReadonlySet<string> = new Set([
    'role-not-found',
    'permission-not-assigned',
    'deny-not-found',
    'assignment-not-found',
]);

const sendDenied = (reply: HttpReply, result: DeniedResult): HttpReply => {
    if (result.reasonCode === 'actor-not-authorized') {
        return sendJson(reply, 403, { error: 'forbidden' });
    }

    return NOT_FOUND_REASONS.has(result.reasonCode)
        ? sendJson(reply, 404, NOT_FOUND_BODY)
        : sendJson(reply, 409, { error: result.reasonCode });
};

const machinePrincipal = (servicePrincipalId: string): RoleAssignmentPrincipalCommand | undefined =>
    ServicePrincipalIdSchema.safeParse(servicePrincipalId).success
        ? { kind: 'machine-principal', servicePrincipalId }
        : undefined;
