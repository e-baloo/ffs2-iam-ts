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
    AuthorizePlatformOperatorResult,
    AuthorizePlatformOperatorService,
} from '../../../application/authorization/AuthorizePlatformOperatorService';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { NOT_FOUND_BODY, UNAVAILABLE_BODY, readBearerToken, setNoStoreHeaders, type HttpReply, type HttpRequest } from './HumanHttpSupport';
import { refuse, refuseUnauthenticated } from './BearerGuardSupport';

const REQUIREMENT_METADATA_KEY = 'iam:platform-operator-requirement';
const PRINCIPAL_REQUEST_KEY = 'platformOperatorPrincipal';

export type PlatformOperatorRequirement = Readonly<{
    /** Sensitive effects require phishing-resistant proof younger than five minutes. */
    requireRecentProof: boolean;
}>;

/** The IAM-authenticated operator principal, to pass unchanged to an operator use case (it re-derives authority). */
export type AuthorizedPlatformOperatorPrincipal = Extract<AuthorizePlatformOperatorResult, { status: 'allowed' }>['principal'];

/** Declares what a route needs; the guard refuses (fail closed) an operator route that declares nothing. */
export const RequirePlatformOperator = (requirement: PlatformOperatorRequirement): MethodDecorator & ClassDecorator =>
    SetMetadata(REQUIREMENT_METADATA_KEY, requirement);

/** Reads a route's declared requirement the way the guard does (handler first, then controller), for documentation. */
export const readPlatformOperatorRequirement = (handler: object, controller: object): PlatformOperatorRequirement | undefined =>
    (Reflect.getMetadata(REQUIREMENT_METADATA_KEY, handler) ?? Reflect.getMetadata(REQUIREMENT_METADATA_KEY, controller)) as
        | PlatformOperatorRequirement
        | undefined;

/** Injects the principal the guard attached after an `allowed` decision. */
export const AuthorizedPlatformOperator = createParamDecorator(
    (_data: unknown, context: ExecutionContext): AuthorizedPlatformOperatorPrincipal | undefined =>
        (context.switchToHttp().getRequest() as Record<string, unknown>)[PRINCIPAL_REQUEST_KEY] as
            | AuthorizedPlatformOperatorPrincipal
            | undefined
);

/**
 * Bearer guard for the `/operator` surface. It only transports: the decision is `AuthorizePlatformOperatorService`.
 * A caller who is authenticated but is not an active platform operator gets the same `404` as an unknown route, so
 * the surface is not discoverable; `recent-proof-required` is the one specific refusal, because an operator needs
 * it to start a step-up login. Every other failure is fail-closed and generic.
 */
@Injectable()
export class PlatformOperatorGuard implements CanActivate {
    constructor(
        private readonly reflector: Reflector,
        @Inject(IAM_DI_TOKENS.PLATFORM_OPERATOR_AUTHORIZER)
        private readonly authorizer: AuthorizePlatformOperatorService | null
    ) {}

    async canActivate(context: ExecutionContext): Promise<boolean> {
        const http = context.switchToHttp();
        const request = http.getRequest<HttpRequest>();
        const reply = http.getResponse<HttpReply>();

        setNoStoreHeaders(reply);

        if (this.authorizer === null) {
            return refuse(503, UNAVAILABLE_BODY);
        }

        const requirement = this.reflector.getAllAndOverride<PlatformOperatorRequirement | undefined>(
            REQUIREMENT_METADATA_KEY,
            [context.getHandler(), context.getClass()]
        );
        const accessToken = readBearerToken(request);

        if (accessToken === undefined) {
            return refuseUnauthenticated(reply);
        }

        // A guarded route without a declaration is a programming error: never fall through to allow.
        if (requirement === undefined) {
            return refuse(403, { error: 'forbidden' });
        }

        let decision: AuthorizePlatformOperatorResult;

        try {
            decision = await this.authorizer.execute({ accessToken, requireRecentProof: requirement.requireRecentProof });
        } catch {
            return refuse(503, UNAVAILABLE_BODY);
        }

        if (decision.status === 'unauthenticated') {
            return refuseUnauthenticated(reply);
        }

        if (decision.status === 'denied') {
            if (decision.reason === 'recent-proof-required') {
                return refuse(403, { error: 'recent-proof-required' });
            }

            return decision.reason === 'not-operator' ? refuse(404, NOT_FOUND_BODY) : refuse(403, { error: 'forbidden' });
        }

        (request as unknown as Record<string, unknown>)[PRINCIPAL_REQUEST_KEY] = decision.principal;

        return true;
    }
}
