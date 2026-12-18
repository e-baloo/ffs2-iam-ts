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

import { status } from '@grpc/grpc-js';
import type { AuthenticateCustomerAccessTokenResult } from '../../../application/authentication/AuthenticateCustomerAccessTokenService';
import type {
    AuthorizeAnyCustomerOperationCommand,
    AuthorizeAnyCustomerOperationResult,
    AuthorizeCustomerOperationCommand,
    AuthorizeCustomerOperationResult,
    CustomerOperationDenialReason,
    CustomerOperationTarget,
} from '../../../application/authorization/AuthorizeCustomerOperationService';
import { MAX_PERMISSION_ALTERNATIVES } from '../../../application/authorization/AuthorizeCustomerOperationService';
import type {
    AuthorizeMachineOperationCommand,
    AuthorizeMachineOperationResult,
    MachineOperationDenialReason,
} from '../../../application/machines/AuthorizeMachineOperationService';
import type { AuthenticatedBcCaller } from '../../../application/ports/BcCallerIdentityResolverPort';
import { isValidPermissionId } from '../../../domain/authorization/PermissionSelector';

/** Longest user access token accepted on the wire; far above a real token, far below a memory problem. */
export const MAX_GRPC_ACCESS_TOKEN_LENGTH = 8 * 1024;

/** A failure that is the transport's answer rather than an authorization decision: it becomes a gRPC status. */
export class GrpcStatusError extends Error {
    constructor(
        readonly code: status,
        message: string
    ) {
        super(message);
    }
}

type TargetMessage = Readonly<{ kind?: string | null; tenant?: Readonly<{ tenantId?: string }> | null }> | null | undefined;
type PrincipalMessage = Readonly<{ userId: string; sessionId: string; customerId: string }>;

export type IntrospectSessionRequest = Readonly<{ userAccessToken: string }>;
export type IntrospectSessionResponse = Readonly<{ active: boolean; principal?: PrincipalMessage }>;
export type CheckPermissionRequest = Readonly<{
    userAccessToken: string;
    permissionId: string;
    target?: TargetMessage;
    requireRecentProof: boolean;
}>;
export type CheckPermissionsRequest = Readonly<{
    userAccessToken: string;
    permissionIds: readonly string[];
    target?: TargetMessage;
    requireRecentProof: boolean;
}>;
export type CheckMachinePermissionRequest = Readonly<{
    machineAccessToken: string;
    permissionId: string;
    target?: TargetMessage;
}>;
export type CheckMachinePermissionResponse = Readonly<{
    outcome: 'OUTCOME_ALLOWED' | 'OUTCOME_DENIED' | 'OUTCOME_UNAUTHENTICATED';
    reason?: string;
    principal?: Readonly<{ servicePrincipalId: string; bindingId: string; customerId: string }>;
}>;
export type CheckResponse = Readonly<{
    outcome: 'OUTCOME_ALLOWED' | 'OUTCOME_DENIED' | 'OUTCOME_UNAUTHENTICATED';
    reason?: string;
    principal?: PrincipalMessage;
    matchedPermissionId?: string;
}>;

/** Exhaustive: adding a domain reason without adding it to the contract fails the type-check. */
const DENIAL_REASONS: Readonly<Record<CustomerOperationDenialReason, string>> = Object.freeze({
    'invalid-request': 'DENIAL_REASON_INVALID_REQUEST',
    'permission-unknown': 'DENIAL_REASON_PERMISSION_UNKNOWN',
    'permission-not-approved': 'DENIAL_REASON_PERMISSION_NOT_APPROVED',
    'membership-unavailable': 'DENIAL_REASON_MEMBERSHIP_UNAVAILABLE',
    'recent-proof-required': 'DENIAL_REASON_RECENT_PROOF_REQUIRED',
    'unknown-permission': 'DENIAL_REASON_UNKNOWN_PERMISSION',
    'ambiguous-permission': 'DENIAL_REASON_AMBIGUOUS_PERMISSION',
    'permission-scope-not-allowed': 'DENIAL_REASON_PERMISSION_SCOPE_NOT_ALLOWED',
    'no-role-assignment': 'DENIAL_REASON_NO_ROLE_ASSIGNMENT',
    'invalid-role-assignment': 'DENIAL_REASON_INVALID_ROLE_ASSIGNMENT',
    'permission-not-in-role': 'DENIAL_REASON_PERMISSION_NOT_IN_ROLE',
    'explicit-deny': 'DENIAL_REASON_EXPLICIT_DENY',
});

/** Exhaustive, like the customer table: a new machine reason must be added to the contract. */
const MACHINE_DENIAL_REASONS: Readonly<Record<MachineOperationDenialReason, string>> = Object.freeze({
    'invalid-request': 'MACHINE_DENIAL_REASON_INVALID_REQUEST',
    'permission-unknown': 'MACHINE_DENIAL_REASON_PERMISSION_UNKNOWN',
    'permission-not-for-audience': 'MACHINE_DENIAL_REASON_PERMISSION_NOT_FOR_AUDIENCE',
    'permission-not-approved': 'MACHINE_DENIAL_REASON_PERMISSION_NOT_APPROVED',
    'tenant-unavailable': 'MACHINE_DENIAL_REASON_TENANT_UNAVAILABLE',
    'token-scope-not-granted': 'MACHINE_DENIAL_REASON_TOKEN_SCOPE_NOT_GRANTED',
    'unknown-permission': 'MACHINE_DENIAL_REASON_UNKNOWN_PERMISSION',
    'ambiguous-permission': 'MACHINE_DENIAL_REASON_AMBIGUOUS_PERMISSION',
    'permission-scope-not-allowed': 'MACHINE_DENIAL_REASON_PERMISSION_SCOPE_NOT_ALLOWED',
    'no-role-assignment': 'MACHINE_DENIAL_REASON_NO_ROLE_ASSIGNMENT',
    'invalid-role-assignment': 'MACHINE_DENIAL_REASON_INVALID_ROLE_ASSIGNMENT',
    'permission-not-in-role': 'MACHINE_DENIAL_REASON_PERMISSION_NOT_IN_ROLE',
    'explicit-deny': 'MACHINE_DENIAL_REASON_EXPLICIT_DENY',
});

type MachineAuthorizer = Readonly<{
    execute(command: AuthorizeMachineOperationCommand): Promise<AuthorizeMachineOperationResult>;
}>;
type Introspector = Readonly<{
    execute(command: { accessToken: string }): Promise<AuthenticateCustomerAccessTokenResult>;
}>;
type Authorizer = Readonly<{
    execute(command: AuthorizeCustomerOperationCommand): Promise<AuthorizeCustomerOperationResult>;
    executeAny(command: AuthorizeAnyCustomerOperationCommand): Promise<AuthorizeAnyCustomerOperationResult>;
}>;

/**
 * Transport-neutral logic of the three V1 methods (ADR-099). The caller BC is already authenticated and allowed
 * to call the method; here the request is shaped, the BC's PermissionId namespaces are enforced, and the
 * decision is the one the HTTP guards already use. Malformed input is an `INVALID_ARGUMENT` status (a defect in
 * the calling BC, never a user decision); an authorization outcome is always in the response body.
 */
export class IamAuthorizationHandlers {
    constructor(
        private readonly introspector: Introspector,
        private readonly authorizer: Authorizer,
        /** `null` when machine tokens cannot be verified; `CheckMachinePermission` is then not implemented. */
        private readonly machineAuthorizer: MachineAuthorizer | null = null
    ) {}

    async introspectSession(request: IntrospectSessionRequest): Promise<IntrospectSessionResponse> {
        const result = await this.introspector.execute({ accessToken: readToken(request?.userAccessToken) });

        return result.status === 'authenticated'
            ? { active: true, principal: toPrincipal(result.principal) }
            : { active: false };
    }

    async checkPermission(request: CheckPermissionRequest, caller: AuthenticatedBcCaller): Promise<CheckResponse> {
        const permissionId = readPermissionId(request?.permissionId, caller);
        const result = await this.authorizer.execute({
            accessToken: readToken(request.userAccessToken),
            permissionId,
            target: readTarget(request.target),
            requireRecentProof: request.requireRecentProof === true,
        });

        return toResponse(result);
    }

    async checkPermissions(request: CheckPermissionsRequest, caller: AuthenticatedBcCaller): Promise<CheckResponse> {
        const alternatives = request?.permissionIds;

        if (!Array.isArray(alternatives) || alternatives.length === 0 || alternatives.length > MAX_PERMISSION_ALTERNATIVES) {
            throw new GrpcStatusError(status.INVALID_ARGUMENT, 'The permission alternatives are invalid.');
        }

        const permissionIds = alternatives.map(permissionId => readPermissionId(permissionId, caller));

        if (new Set(permissionIds).size !== permissionIds.length) {
            throw new GrpcStatusError(status.INVALID_ARGUMENT, 'The permission alternatives are invalid.');
        }

        const result = await this.authorizer.executeAny({
            accessToken: readToken(request.userAccessToken),
            permissionIds,
            target: readTarget(request.target),
            requireRecentProof: request.requireRecentProof === true,
        });

        return toResponse(result);
    }

    /**
     * The audience a machine token must name is the calling BC's own `machineResource`, from its pinned identity;
     * nothing in the request can change it.
     */
    async checkMachinePermission(
        request: CheckMachinePermissionRequest,
        caller: AuthenticatedBcCaller
    ): Promise<CheckMachinePermissionResponse> {
        const machineAuthorizer = this.machineAuthorizer;
        const expectedResource = caller.machineResource;

        if (machineAuthorizer === null || expectedResource === undefined) {
            throw new GrpcStatusError(status.UNIMPLEMENTED, 'Machine decisions are not available for this caller.');
        }

        const permissionId = readPermissionId(request?.permissionId, caller);
        const result = await machineAuthorizer.execute({
            accessToken: readToken(request.machineAccessToken),
            expectedResource,
            permissionId,
            target: readTarget(request.target),
        });

        switch (result.status) {
            case 'allowed':
                return {
                    outcome: 'OUTCOME_ALLOWED',
                    principal: {
                        servicePrincipalId: result.principal.servicePrincipalId,
                        bindingId: result.principal.bindingId,
                        customerId: result.principal.customerId,
                    },
                };
            case 'denied':
                return { outcome: 'OUTCOME_DENIED', reason: MACHINE_DENIAL_REASONS[result.reason] };
            case 'unauthenticated':
                return { outcome: 'OUTCOME_UNAUTHENTICATED' };
            default:
                // The token verifier or storage was unavailable: a technical failure, never a decision.
                throw new Error('Machine authorization is temporarily unavailable.');
        }
    }
}

const readToken = (value: unknown): string => {
    if (typeof value !== 'string' || value.length > MAX_GRPC_ACCESS_TOKEN_LENGTH) {
        throw new GrpcStatusError(status.INVALID_ARGUMENT, 'The access token is invalid.');
    }

    return value;
};

/**
 * A malformed id is the calling BC's defect (`INVALID_ARGUMENT`); a well-formed one outside the BC's namespaces
 * is refused as `PERMISSION_DENIED` before any user state is read, so a BC can never probe another BC's catalog.
 */
const readPermissionId = (value: unknown, caller: AuthenticatedBcCaller): string => {
    if (!isValidPermissionId(value)) {
        throw new GrpcStatusError(status.INVALID_ARGUMENT, 'The permission is invalid.');
    }

    const namespace = value.split(/[:.]/, 1)[0] ?? '';

    if (!caller.allowedPermissionNamespaces.has(namespace)) {
        throw new GrpcStatusError(status.PERMISSION_DENIED, 'The caller may not ask about this permission.');
    }

    return value;
};

const readTarget = (target: TargetMessage): CustomerOperationTarget => {
    if (target?.kind === 'customer') {
        return { kind: 'customer' };
    }

    if (target?.kind === 'tenant' && typeof target.tenant?.tenantId === 'string') {
        return { kind: 'tenant', tenantId: target.tenant.tenantId };
    }

    throw new GrpcStatusError(status.INVALID_ARGUMENT, 'The target is invalid.');
};

const toPrincipal = (principal: PrincipalMessage): PrincipalMessage => ({
    userId: principal.userId,
    sessionId: principal.sessionId,
    customerId: principal.customerId,
});

const toResponse = (result: AuthorizeCustomerOperationResult | AuthorizeAnyCustomerOperationResult): CheckResponse => {
    if (result.status === 'allowed') {
        return {
            outcome: 'OUTCOME_ALLOWED',
            principal: toPrincipal(result.principal),
            ...('matchedPermissionId' in result ? { matchedPermissionId: result.matchedPermissionId } : {}),
        };
    }

    return result.status === 'denied'
        ? { outcome: 'OUTCOME_DENIED', reason: DENIAL_REASONS[result.reason] }
        : { outcome: 'OUTCOME_UNAUTHENTICATED' };
};
