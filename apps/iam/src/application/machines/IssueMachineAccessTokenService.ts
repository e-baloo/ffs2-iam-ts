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
    MACHINE_ACCESS_TOKEN_LIFETIME_SECONDS,
    type MachineAccessTokenSignerPort,
} from '../ports/MachineAccessTokenPort';
import { MachineClientCredentialsAuthenticationError } from '../ports/MachineClientCredentialsAuthenticatorPort';
import type { ClockPort } from '../ports/ClockPort';
import type { MachineTokenScopePolicyPort } from '../ports/MachineTokenScopePolicyPort';
import type { UuidV7Port } from '../ports/UuidV7Port';
import { resolveMachineTokenScopeCeiling } from '../../domain/authorization/MachineTokenScopeCeiling';
import { isValidMachineResourceIdentifier } from '../../domain/authorization/MachineTokenAudience';
import { parseMachineTokenScope } from '../../domain/authorization/MachineTokenScope';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import type { MachineClientCredentials } from '../ports/MachineClientCredentialsAuthenticatorPort';
import type { AuthenticateMachineClientCredentialsService } from './AuthenticateMachineClientCredentialsService';
import { isValidMachineClientCredentials } from './MachineClientCredentialsValidation';
import type { CustomerId, ServicePrincipalId } from '../../domain/identifiers';
import type { MachineTokenIssuanceDenialReason } from '../ports/MachinePrincipalAuditEventFactoryPort';
import type { MachineTokenIssuanceDenialRecorderPort } from './RecordMachineTokenIssuanceDenialService';
import type { MachineTokenIssuanceRecorderPort } from './RecordMachineTokenIssuanceService';

export type IssueMachineAccessTokenCommand = {
    readonly credentials: MachineClientCredentials;
    /** One exact receiving-BC resource identifier; never treated as authority by itself. */
    readonly resource: string;
    /** Non-empty OAuth scope value containing exact PermissionIds. */
    readonly scope: string;
};

export type IssueMachineAccessTokenResult =
    | Readonly<{
          status: 'issued';
          accessToken: string;
          tokenType: 'Bearer';
          expiresIn: typeof MACHINE_ACCESS_TOKEN_LIFETIME_SECONDS;
      }>
    | Readonly<{ status: 'rejected'; error: 'invalid_request' | 'invalid_client' | 'invalid_scope' | 'invalid_target' }>
    | Readonly<{ status: 'temporarily-unavailable' }>;

const INVALID_REQUEST: IssueMachineAccessTokenResult = Object.freeze({
    status: 'rejected',
    error: 'invalid_request',
});
const INVALID_CLIENT: IssueMachineAccessTokenResult = Object.freeze({
    status: 'rejected',
    error: 'invalid_client',
});
const INVALID_SCOPE: IssueMachineAccessTokenResult = Object.freeze({
    status: 'rejected',
    error: 'invalid_scope',
});
const INVALID_TARGET: IssueMachineAccessTokenResult = Object.freeze({
    status: 'rejected',
    error: 'invalid_target',
});
const REJECTION_REASONS = Object.freeze({
    invalid_request: 'invalid-request',
    invalid_client: 'invalid-client',
    invalid_scope: 'invalid-scope',
    invalid_target: 'invalid-target',
} as const satisfies Record<string, MachineTokenIssuanceDenialReason>);
const TEMPORARILY_UNAVAILABLE: IssueMachineAccessTokenResult = Object.freeze({ status: 'temporarily-unavailable' });

/**
 * Completes the internal machine credential-to-IAM-token path. This service is
 * not an HTTP endpoint and performs no business authorization decision: issued
 * PermissionIds remain ceilings over current IAM RBAC.
 */
export class IssueMachineAccessTokenService {
    constructor(
        private readonly authenticateClient: Pick<AuthenticateMachineClientCredentialsService, 'execute'>,
        private readonly scopePolicy: MachineTokenScopePolicyPort,
        private readonly accessTokens: MachineAccessTokenSignerPort,
        private readonly clock: ClockPort,
        private readonly uuidV7: UuidV7Port,
        private readonly denials?: MachineTokenIssuanceDenialRecorderPort,
        /** Optional sampled audit of issued tokens (ADR-095); it never changes the OAuth answer. */
        private readonly issuances?: MachineTokenIssuanceRecorderPort
    ) {}

    async execute(command: IssueMachineAccessTokenCommand): Promise<IssueMachineAccessTokenResult> {
        const state: { principal?: { servicePrincipalId: ServicePrincipalId; customerId: CustomerId } } = {};
        const result = await this.issue(command, state);

        if (result.status === 'issued' && state.principal !== undefined) {
            this.issuances?.record(Object.freeze(state.principal));
        }

        if (result.status === 'rejected') {
            this.denials?.record(
                REJECTION_REASONS[result.error],
                state.principal === undefined ? undefined : Object.freeze(state.principal)
            );
        }

        return result;
    }

    private async issue(
        command: IssueMachineAccessTokenCommand,
        state: { principal?: { servicePrincipalId: ServicePrincipalId; customerId: CustomerId } }
    ): Promise<IssueMachineAccessTokenResult> {
        const request = readCommand(command);

        if (request === undefined) {
            return INVALID_REQUEST;
        }

        if (!isValidMachineClientCredentials(request.credentials)) {
            return INVALID_CLIENT;
        }

        if (!isValidMachineResourceIdentifier(request.resource)) {
            return INVALID_TARGET;
        }

        const parsedScope = parseMachineTokenScope(request.scope);

        if (parsedScope.status !== 'accepted') {
            return INVALID_SCOPE;
        }

        let principal;

        try {
            principal = await this.authenticateClient.execute({ credentials: request.credentials });
        } catch (error) {
            if (error instanceof MachineClientCredentialsAuthenticationError) {
                return error.reason === 'invalid-credentials' ? INVALID_CLIENT : TEMPORARILY_UNAVAILABLE;
            }

            return TEMPORARILY_UNAVAILABLE;
        }

        if (principal.status !== 'resolved') {
            return INVALID_CLIENT;
        }

        state.principal = { servicePrincipalId: principal.servicePrincipalId, customerId: principal.customerId };

        let policySnapshot;

        try {
            policySnapshot = await this.scopePolicy.resolveApprovedPermissionIds(principal.customerId, request.resource);
        } catch {
            return TEMPORARILY_UNAVAILABLE;
        }

        if (policySnapshot === undefined) {
            return INVALID_TARGET;
        }

        if (policySnapshot === null || typeof policySnapshot !== 'object' || policySnapshot.resource !== request.resource) {
            return TEMPORARILY_UNAVAILABLE;
        }

        const scopeCeiling = resolveMachineTokenScopeCeiling({
            requestedPermissionIds: parsedScope.permissionIds,
            approvedPermissionIdsForReceivingBc: policySnapshot.approvedPermissionIds,
        });

        if (scopeCeiling.status !== 'accepted') {
            return scopeCeiling.reason === 'invalid-approved-catalog'
                ? TEMPORARILY_UNAVAILABLE
                : INVALID_SCOPE;
        }

        let issuedAtSeconds: ReturnType<ClockPort['now']>;

        try {
            issuedAtSeconds = this.clock.now();
        } catch {
            return TEMPORARILY_UNAVAILABLE;
        }

        const expiresAtSecondsValue = issuedAtSeconds + MACHINE_ACCESS_TOKEN_LIFETIME_SECONDS;

        if (
            !Number.isSafeInteger(issuedAtSeconds) ||
            issuedAtSeconds < 0 ||
            !Number.isSafeInteger(expiresAtSecondsValue)
        ) {
            return TEMPORARILY_UNAVAILABLE;
        }

        let expiresAtSeconds;

        try {
            expiresAtSeconds = parseUnixTimestampSeconds(expiresAtSecondsValue);
        } catch {
            return TEMPORARILY_UNAVAILABLE;
        }

        try {
            const accessToken = await this.accessTokens.issueMachineAccessToken({
                servicePrincipalId: principal.servicePrincipalId,
                bindingId: principal.bindingId,
                resource: request.resource,
                permissionIds: scopeCeiling.permissionIds,
                tokenId: this.uuidV7.generate(),
                issuedAtSeconds,
                notBeforeSeconds: issuedAtSeconds,
                expiresAtSeconds,
            });

            return Object.freeze({
                status: 'issued',
                accessToken,
                tokenType: 'Bearer',
                expiresIn: MACHINE_ACCESS_TOKEN_LIFETIME_SECONDS,
            });
        } catch {
            return TEMPORARILY_UNAVAILABLE;
        }
    }
}

const readCommand = (value: unknown): IssueMachineAccessTokenCommand | undefined => {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
        return undefined;
    }

    const candidate = value as Record<string, unknown>;

    if (
        !Object.hasOwn(candidate, 'credentials') ||
        !Object.hasOwn(candidate, 'resource') ||
        !Object.hasOwn(candidate, 'scope') ||
        typeof candidate.resource !== 'string' ||
        typeof candidate.scope !== 'string'
    ) {
        return undefined;
    }

    return candidate as unknown as IssueMachineAccessTokenCommand;
};
