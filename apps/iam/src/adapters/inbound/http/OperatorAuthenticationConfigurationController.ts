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

import { Controller, Delete, Inject, Param, Put, Req, Res, UseGuards } from '@nestjs/common';
import type { ManageAuthenticationConfigurationService } from '../../../application/authentication/ManageAuthenticationConfigurationService';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { ApiContract } from '../../../contracts/http/HttpOperationContract';
import {
    AssurancePolicyBodySchema,
    operatorAuthenticationConfigurationContracts as contracts,
} from '../../../contracts/http/OperatorAuthenticationConfigurationHttpContract';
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
    hasJsonContentType,
    sendJson,
    type HttpReply,
    type HttpRequest,
} from './HumanHttpSupport';

type Operator = AuthorizedPlatformOperatorPrincipal | undefined;
type Outcome = ReturnType<ManageAuthenticationConfigurationService['approveConnection']>;

/**
 * Platform-operator approval of the configured OIDC connection and activation of the assurance policy per customer
 * (ADR-087). Every route needs an active operator with strictly fresh (`PT5M`) proof, and none returns a body: the
 * issuer is read from configuration and the policy profile is a single literal. The use case re-derives authority
 * and writes the audit evidence; this controller validates shapes and maps outcomes: `404` for an absent, unusable
 * or malformed target or a connection that is not the configured one, `403` for lost authority, `400` for a
 * rejected body, `503` without detail on failure or when the use case is not configured. Both commands are
 * idempotent, so there is no `409`.
 */
@Controller('operator')
@UseGuards(PlatformOperatorGuard)
export class OperatorAuthenticationConfigurationController {
    constructor(
        @Inject(IAM_DI_TOKENS.AUTHENTICATION_CONFIGURATION_MANAGER)
        private readonly manager: ManageAuthenticationConfigurationService | null
    ) {}

    @Put('customers/:customerId/oidc-connections/:connectionId/approval')
    @ApiContract(contracts.approveConnection)
    @RequirePlatformOperator({ requireRecentProof: true })
    approveConnection(
        @Param('customerId') customerId: string,
        @Param('connectionId') connectionId: string,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.run(reply, operator, customerId, (manager, authenticatedOperator) =>
            manager.approveConnection({ customerId, connectionId, authenticatedOperator, origin: 'http' })
        );
    }

    @Delete('customers/:customerId/oidc-connections/:connectionId/approval')
    @ApiContract(contracts.revokeConnection)
    @RequirePlatformOperator({ requireRecentProof: true })
    revokeConnection(
        @Param('customerId') customerId: string,
        @Param('connectionId') connectionId: string,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.run(reply, operator, customerId, (manager, authenticatedOperator) =>
            manager.revokeConnection({ customerId, connectionId, authenticatedOperator, origin: 'http' })
        );
    }

    @Put('customers/:customerId/human-authentication-policy')
    @ApiContract(contracts.activateAssurancePolicy)
    @RequirePlatformOperator({ requireRecentProof: true })
    activateAssurancePolicy(
        @Param('customerId') customerId: string,
        @Req() request: HttpRequest,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        if (!hasJsonContentType(request)) {
            return sendJson(reply, 415, { error: 'unsupported-media-type' });
        }

        const body = AssurancePolicyBodySchema.safeParse(request.body);

        if (!body.success) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        return this.run(reply, operator, customerId, (manager, authenticatedOperator) =>
            manager.activateAssurancePolicy({
                customerId,
                requiredAssuranceProfile: body.data.requiredAssuranceProfile,
                authenticatedOperator,
                origin: 'http',
            })
        );
    }

    @Delete('customers/:customerId/human-authentication-policy')
    @ApiContract(contracts.revokeAssurancePolicy)
    @RequirePlatformOperator({ requireRecentProof: true })
    revokeAssurancePolicy(
        @Param('customerId') customerId: string,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.run(reply, operator, customerId, (manager, authenticatedOperator) =>
            manager.revokeAssurancePolicy({
                customerId,
                requiredAssuranceProfile: 'webauthn_uv_v1',
                authenticatedOperator,
                origin: 'http',
            })
        );
    }

    private run(
        reply: HttpReply,
        operator: Operator,
        customerId: string,
        invoke: (manager: ManageAuthenticationConfigurationService, operator: AuthorizedPlatformOperatorPrincipal) => Outcome
    ): HttpReply {
        if (operator === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (this.manager === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        if (!CustomerIdSchema.safeParse(customerId).success) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = invoke(this.manager, operator);

            if (result.status === 'completed') {
                return reply.code(204).send();
            }

            if (result.reasonCode === 'actor-not-authorized') {
                return sendJson(reply, 403, { error: 'forbidden' });
            }

            return result.reasonCode === 'invalid-command'
                ? sendJson(reply, 400, { error: 'invalid-request' })
                : sendJson(reply, 404, NOT_FOUND_BODY);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }
}
