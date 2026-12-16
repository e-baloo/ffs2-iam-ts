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
    HttpException,
    Inject,
    Injectable,
    SetMetadata,
    type CanActivate,
    type ExecutionContext,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type {
    AuthorizeCustomerOperationResult,
    AuthorizeCustomerOperationService,
    CustomerOperationTarget,
} from '../../../application/authorization/AuthorizeCustomerOperationService';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import {
    UNAVAILABLE_BODY,
    readBearerToken,
    setNoStoreHeaders,
    type HttpReply,
    type HttpRequest,
} from './HumanHttpSupport';

const REQUIREMENT_METADATA_KEY = 'iam:customer-operation-requirement';
const PRINCIPAL_REQUEST_KEY = 'customerPrincipal';

/** Where the guarded operation applies inside the session customer; a request can never name another customer. */
export type CustomerOperationRouteTarget =
    | Readonly<{ kind: 'customer' }>
    /** The tenant id is read from this route parameter and resolved inside the token's customer. */
    | Readonly<{ kind: 'tenant'; param: string }>;

export type CustomerOperationRequirement = Readonly<{
    /** Exact catalog PermissionId. */
    permissionId: string;
    target: CustomerOperationRouteTarget;
    /** Sensitive effects require phishing-resistant proof younger than five minutes. */
    requireRecentProof?: boolean;
}>;

/** The authenticated, authorized caller. Contains identifiers only — never the token or any credential. */
export type AuthorizedCustomerPrincipal = Extract<AuthorizeCustomerOperationResult, { status: 'allowed' }>['principal'];

/** Declares what a route needs; the guard refuses (fail closed) a guarded route that declares nothing. */
export const RequireCustomerOperation = (requirement: CustomerOperationRequirement): MethodDecorator & ClassDecorator =>
    SetMetadata(REQUIREMENT_METADATA_KEY, requirement);

/** Injects the principal the guard attached after an `allowed` decision. */
export const AuthorizedCustomer = createParamDecorator(
    (_data: unknown, context: ExecutionContext): AuthorizedCustomerPrincipal | undefined =>
        (context.switchToHttp().getRequest() as Record<string, unknown>)[PRINCIPAL_REQUEST_KEY] as
            | AuthorizedCustomerPrincipal
            | undefined
);

type GuardedRequest = HttpRequest & { readonly params?: unknown };

/**
 * Bearer guard for IAM-hosted routes acting on a customer. It only transports: the single decision (token
 * verification, session/epoch/membership, catalog approval, scoped RBAC, optional recent proof, activity) is
 * `AuthorizeCustomerOperationService`. A Bearer header is not an ambient browser credential, so there is no
 * Origin check here; cookie-authenticated mutations keep their own gate. Every failure is fail-closed and
 * generic, except `recent-proof-required`, which the SPA needs in order to start a step-up login.
 */
@Injectable()
export class CustomerOperationGuard implements CanActivate {
    constructor(
        private readonly reflector: Reflector,
        @Inject(IAM_DI_TOKENS.CUSTOMER_OPERATION_AUTHORIZER)
        private readonly authorizer: AuthorizeCustomerOperationService | null
    ) {}

    async canActivate(context: ExecutionContext): Promise<boolean> {
        const http = context.switchToHttp();
        const request = http.getRequest<GuardedRequest>();
        const reply = http.getResponse<HttpReply>();

        setNoStoreHeaders(reply);

        if (this.authorizer === null) {
            return this.refuse(503, UNAVAILABLE_BODY);
        }

        const requirement = this.reflector.getAllAndOverride<CustomerOperationRequirement | undefined>(
            REQUIREMENT_METADATA_KEY,
            [context.getHandler(), context.getClass()]
        );
        const accessToken = readBearerToken(request);

        if (accessToken === undefined) {
            return this.refuseUnauthenticated(reply);
        }

        // A guarded route without a usable declaration is a programming error: never fall through to allow.
        const target = requirement === undefined ? undefined : resolveTarget(requirement.target, request.params);

        if (requirement === undefined || target === undefined) {
            return this.refuse(requirement === undefined ? 403 : 400, {
                error: requirement === undefined ? 'forbidden' : 'invalid-request',
            });
        }

        let decision: AuthorizeCustomerOperationResult;

        try {
            decision = await this.authorizer.execute({
                accessToken,
                permissionId: requirement.permissionId,
                target,
                requireRecentProof: requirement.requireRecentProof === true,
            });
        } catch {
            return this.refuse(503, UNAVAILABLE_BODY);
        }

        if (decision.status === 'unauthenticated') {
            return this.refuseUnauthenticated(reply);
        }

        if (decision.status === 'denied') {
            if (decision.reason === 'recent-proof-required') {
                return this.refuse(403, { error: 'recent-proof-required' });
            }

            return decision.reason === 'invalid-request'
                ? this.refuse(400, { error: 'invalid-request' })
                : this.refuse(403, { error: 'forbidden' });
        }

        (request as unknown as Record<string, unknown>)[PRINCIPAL_REQUEST_KEY] = decision.principal;

        return true;
    }

    /** Nest turns a `false` into its own 403, so every refusal is an exception carrying the exact status and body. */
    private refuse(statusCode: number, body: unknown): never {
        throw new HttpException(body as Record<string, unknown>, statusCode);
    }

    private refuseUnauthenticated(reply: HttpReply): never {
        reply.header('WWW-Authenticate', 'Bearer');

        return this.refuse(401, { error: 'unauthenticated' });
    }
}

const resolveTarget = (target: CustomerOperationRouteTarget, params: unknown): CustomerOperationTarget | undefined => {
    if (target.kind === 'customer') {
        return Object.freeze({ kind: 'customer' });
    }

    const value =
        params !== null && typeof params === 'object' ? (params as Record<string, unknown>)[target.param] : undefined;

    return typeof value === 'string' && value.length > 0 && value.length <= 64
        ? Object.freeze({ kind: 'tenant', tenantId: value })
        : undefined;
};
