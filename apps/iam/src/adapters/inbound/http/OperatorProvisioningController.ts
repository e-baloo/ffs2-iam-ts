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

import { Controller, Inject, Param, Post, Req, Res, UseGuards } from '@nestjs/common';
import type { z } from 'zod';
import type { ProvisionUserByOperatorService } from '../../../application/identities/ProvisionUserByOperatorService';
import type { CreateCustomerMembershipByOperatorService } from '../../../application/memberships/CreateCustomerMembershipByOperatorService';
import type { CreateTenantMembershipByOperatorService } from '../../../application/memberships/CreateTenantMembershipByOperatorService';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { ApiContract } from '../../../contracts/http/HttpOperationContract';
import {
    CreateCustomerMembershipBodySchema,
    CreateTenantMembershipBodySchema,
    CreateUserBodySchema,
    operatorProvisioningContracts,
} from '../../../contracts/http/OperatorProvisioningHttpContract';
import { CustomerIdSchema, TenantIdSchema } from '../../../domain/identifiers';
import {
    AuthorizedPlatformOperator,
    PlatformOperatorGuard,
    RequirePlatformOperator,
    type AuthorizedPlatformOperatorPrincipal,
} from './PlatformOperatorGuard';
import {
    NOT_FOUND_BODY,
    UNAVAILABLE_BODY,
    hasJsonContentType,
    sendJson,
    type HttpReply,
    type HttpRequest,
} from './HumanHttpSupport';

type Operator = AuthorizedPlatformOperatorPrincipal | undefined;
type DeniedResult = Readonly<{ status: 'denied'; reasonCode: string }>;
type Created = Readonly<{ status: 'created'; body: Readonly<Record<string, string>> }>;

/**
 * Platform-operator provisioning of Users and memberships (ADR-086): `POST /operator/users` creates a User with its
 * exact provider identity, and the two membership routes add an existing User to a customer or one of its tenants.
 * Every route needs an active operator with strictly fresh (`PT5M`) proof; the use cases re-derive that authority
 * inside their transaction and write the audit evidence, so this controller validates shapes and maps outcomes:
 * `415` and `400` for the request, `403` for lost authority, `404` for an absent or malformed customer or tenant,
 * `409` with the use case's reason code for any other refusal, `503` without detail on failure or when a use case
 * is not configured. Nothing here carries a credential, and provisioning grants no permission and opens no session.
 */
@Controller('operator')
@UseGuards(PlatformOperatorGuard)
export class OperatorProvisioningController {
    constructor(
        @Inject(IAM_DI_TOKENS.OPERATOR_USER_PROVISIONER)
        private readonly userProvisioner: ProvisionUserByOperatorService | null,
        @Inject(IAM_DI_TOKENS.OPERATOR_CUSTOMER_MEMBERSHIP_CREATOR)
        private readonly customerMemberships: CreateCustomerMembershipByOperatorService | null,
        @Inject(IAM_DI_TOKENS.OPERATOR_TENANT_MEMBERSHIP_CREATOR)
        private readonly tenantMemberships: CreateTenantMembershipByOperatorService | null
    ) {}

    /** Creates a User with its identity; body exactly `{issuer, subject}`. `201 {userId}`. */
    @Post('users')
    @ApiContract(operatorProvisioningContracts.createUser)
    @RequirePlatformOperator({ requireRecentProof: true })
    createUser(@Req() request: HttpRequest, @AuthorizedPlatformOperator() operator: Operator, @Res() reply: HttpReply): HttpReply {
        return this.write(request, reply, operator, this.userProvisioner, CreateUserBodySchema, true, (service, body, authenticatedOperator) => {
            const result = service.execute({ issuer: body.issuer, subject: body.subject, authenticatedOperator, origin: 'http' });

            return result.status === 'completed' ? { status: 'created', body: { userId: result.value.userId } } : result;
        });
    }

    /** Adds a User to a customer; body `{userId, displayLabel?}`. `201 {userId, customerId}`. */
    @Post('customers/:customerId/memberships')
    @ApiContract(operatorProvisioningContracts.createCustomerMembership)
    @RequirePlatformOperator({ requireRecentProof: true })
    createCustomerMembership(
        @Param('customerId') customerId: string,
        @Req() request: HttpRequest,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.write(
            request,
            reply,
            operator,
            this.customerMemberships,
            CreateCustomerMembershipBodySchema,
            CustomerIdSchema.safeParse(customerId).success,
            (service, body, authenticatedOperator) => {
                const result = service.execute({
                    customerId,
                    userId: body.userId,
                    ...(body.displayLabel === undefined ? {} : { displayLabel: body.displayLabel }),
                    authenticatedOperator,
                    origin: 'http',
                });

                return result.status === 'completed'
                    ? { status: 'created', body: { userId: result.value.userId, customerId: result.value.customerId } }
                    : result;
            }
        );
    }

    /** Adds a member of a customer to one of its tenants; body exactly `{userId}`. `201 {userId, customerId, tenantId}`. */
    @Post('customers/:customerId/tenants/:tenantId/memberships')
    @ApiContract(operatorProvisioningContracts.createTenantMembership)
    @RequirePlatformOperator({ requireRecentProof: true })
    createTenantMembership(
        @Param('customerId') customerId: string,
        @Param('tenantId') tenantId: string,
        @Req() request: HttpRequest,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.write(
            request,
            reply,
            operator,
            this.tenantMemberships,
            CreateTenantMembershipBodySchema,
            CustomerIdSchema.safeParse(customerId).success && TenantIdSchema.safeParse(tenantId).success,
            (service, body, authenticatedOperator) => {
                const result = service.execute({ customerId, tenantId, userId: body.userId, authenticatedOperator, origin: 'http' });

                return result.status === 'completed'
                    ? {
                          status: 'created',
                          body: { userId: result.value.userId, customerId: result.value.customerId, tenantId: result.value.tenantId },
                      }
                    : result;
            }
        );
    }

    /**
     * Shared body of the creating routes: content type and exact body shape first (`415`/`400`), then an authorized
     * operator (`403`), a configured use case (`503`) and well-formed path ids (`404`).
     */
    private write<TService, TBody extends z.ZodType>(
        request: HttpRequest,
        reply: HttpReply,
        operator: Operator,
        service: TService | null,
        bodySchema: TBody,
        validPath: boolean,
        invoke: (service: TService, body: z.infer<TBody>, authenticatedOperator: AuthorizedPlatformOperatorPrincipal) => DeniedResult | Created
    ): HttpReply {
        if (!hasJsonContentType(request)) {
            return sendJson(reply, 415, { error: 'unsupported-media-type' });
        }

        const body = bodySchema.safeParse(request.body);

        if (!body.success) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        if (operator === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (service === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        if (!validPath) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = invoke(service, body.data, operator);

            return result.status === 'created' ? sendJson(reply, 201, result.body) : sendDenied(reply, result);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }
}

const NOT_FOUND_REASONS: ReadonlySet<string> = new Set(['customer-unavailable', 'tenant-unavailable']);

const sendDenied = (reply: HttpReply, result: DeniedResult): HttpReply => {
    if (result.reasonCode === 'actor-not-authorized') {
        return sendJson(reply, 403, { error: 'forbidden' });
    }

    if (result.reasonCode === 'invalid-command') {
        return sendJson(reply, 400, { error: 'invalid-request' });
    }

    return NOT_FOUND_REASONS.has(result.reasonCode)
        ? sendJson(reply, 404, NOT_FOUND_BODY)
        : sendJson(reply, 409, { error: result.reasonCode });
};
