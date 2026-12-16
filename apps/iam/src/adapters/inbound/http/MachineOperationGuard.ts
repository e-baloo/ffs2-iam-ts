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

import {
    createParamDecorator,
    Inject,
    Injectable,
    SetMetadata,
    type CanActivate,
    type ExecutionContext,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type {
    AuthorizeMachineOperationResult,
    AuthorizeMachineOperationService,
} from '../../../application/machines/AuthorizeMachineOperationService';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { isValidMachineResourceIdentifier } from '../../../domain/authorization/MachineTokenAudience';
import { refuse, refuseUnauthenticated, resolveRouteTarget, type RouteTarget } from './BearerGuardSupport';
import { UNAVAILABLE_BODY, readBearerToken, setNoStoreHeaders, type HttpReply, type HttpRequest } from './HumanHttpSupport';

const REQUIREMENT_METADATA_KEY = 'iam:machine-operation-requirement';
const PRINCIPAL_REQUEST_KEY = 'machinePrincipal';

export type MachineOperationRequirement = Readonly<{
    /**
     * The exact resource identifier (token audience) this route serves. It is declared in code, never read from
     * the request: a token minted for another consuming BC must not be accepted here.
     */
    expectedResource: string;
    /** Exact catalog PermissionId owned by that resource's catalog. */
    permissionId: string;
    target: RouteTarget;
}>;

/** The authenticated, authorized machine caller. Identifiers only — never the token or any credential. */
export type AuthorizedMachinePrincipal = Extract<AuthorizeMachineOperationResult, { status: 'allowed' }>['principal'];

/** Declares what a route needs; the guard refuses (fail closed) a guarded route that declares nothing usable. */
export const RequireMachineOperation = (requirement: MachineOperationRequirement): MethodDecorator & ClassDecorator =>
    SetMetadata(REQUIREMENT_METADATA_KEY, requirement);

/** Injects the machine principal the guard attached after an `allowed` decision. */
export const AuthorizedMachine = createParamDecorator(
    (_data: unknown, context: ExecutionContext): AuthorizedMachinePrincipal | undefined =>
        (context.switchToHttp().getRequest() as Record<string, unknown>)[PRINCIPAL_REQUEST_KEY] as
            | AuthorizedMachinePrincipal
            | undefined
);

type GuardedRequest = HttpRequest & { readonly params?: unknown };

/**
 * Bearer guard for IAM-hosted routes called by a machine principal. As with the human guard it only transports:
 * the single decision (IAM machine token for the exact declared audience, current binding/principal/customer,
 * catalog ownership and approval, token scope ceiling, current scoped RBAC) is `AuthorizeMachineOperationService`,
 * which writes nothing. Every failure is generic and fail-closed; a temporary store or key failure is `503`, not
 * a denial, so a consumer retries instead of treating the principal as unauthorized.
 */
@Injectable()
export class MachineOperationGuard implements CanActivate {
    constructor(
        private readonly reflector: Reflector,
        @Inject(IAM_DI_TOKENS.MACHINE_OPERATION_AUTHORIZER)
        private readonly authorizer: AuthorizeMachineOperationService | null
    ) {}

    async canActivate(context: ExecutionContext): Promise<boolean> {
        const http = context.switchToHttp();
        const request = http.getRequest<GuardedRequest>();
        const reply = http.getResponse<HttpReply>();

        setNoStoreHeaders(reply);

        if (this.authorizer === null) {
            return refuse(503, UNAVAILABLE_BODY);
        }

        const requirement = this.reflector.getAllAndOverride<MachineOperationRequirement | undefined>(
            REQUIREMENT_METADATA_KEY,
            [context.getHandler(), context.getClass()]
        );

        // A missing or malformed declaration is a programming error: refuse before the token is even considered.
        if (requirement === undefined || !isValidMachineResourceIdentifier(requirement.expectedResource)) {
            return refuse(403, { error: 'forbidden' });
        }

        const accessToken = readBearerToken(request);

        if (accessToken === undefined) {
            return refuseUnauthenticated(reply);
        }

        const target = resolveRouteTarget(requirement.target, request.params);

        if (target === undefined) {
            return refuse(400, { error: 'invalid-request' });
        }

        let decision: AuthorizeMachineOperationResult;

        try {
            decision = await this.authorizer.execute({
                accessToken,
                expectedResource: requirement.expectedResource,
                permissionId: requirement.permissionId,
                target,
            });
        } catch {
            return refuse(503, UNAVAILABLE_BODY);
        }

        switch (decision.status) {
            case 'unauthenticated':
                return refuseUnauthenticated(reply);
            case 'temporarily-unavailable':
                return refuse(503, UNAVAILABLE_BODY);
            case 'denied':
                return decision.reason === 'invalid-request'
                    ? refuse(400, { error: 'invalid-request' })
                    : refuse(403, { error: 'forbidden' });
            case 'allowed':
                (request as unknown as Record<string, unknown>)[PRINCIPAL_REQUEST_KEY] = decision.principal;

                return true;
            default:
                // An unknown future status is a denial, never an allow.
                return refuse(403, { error: 'forbidden' });
        }
    }
}
