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

import type { MachineAccessTokenClaims, MachineAccessTokenVerifierPort } from '../ports/MachineAccessTokenPort';
import type { ClockPort } from '../ports/ClockPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { CustomerId } from '../../domain/identifiers';
import { isValidMachineResourceIdentifier } from '../../domain/authorization/MachineTokenAudience';

export type AuthenticateMachineAccessTokenCommand = {
    readonly accessToken: string;
    /** Derived from the caller BC's authenticated mTLS identity, not request data. */
    readonly expectedResource: string;
};

export type AuthenticatedMachinePrincipal = Readonly<{
    servicePrincipalId: MachineAccessTokenClaims['servicePrincipalId'];
    bindingId: MachineAccessTokenClaims['bindingId'];
    customerId: CustomerId;
    resource: string;
    permissionIds: readonly string[];
    tokenId: MachineAccessTokenClaims['tokenId'];
}>;

export type AuthenticateMachineAccessTokenResult =
    | Readonly<{ status: 'authenticated'; principal: AuthenticatedMachinePrincipal }>
    | Readonly<{ status: 'unauthenticated' }>
    | Readonly<{ status: 'temporarily-unavailable' }>;

const UNAUTHENTICATED: AuthenticateMachineAccessTokenResult = Object.freeze({ status: 'unauthenticated' });
const TEMPORARILY_UNAVAILABLE: AuthenticateMachineAccessTokenResult = Object.freeze({ status: 'temporarily-unavailable' });

/**
 * Verifies an IAM machine token and its current binding/principal/customer state.
 * This is authentication only; it does not evaluate PermissionId RBAC or expose a route.
 */
export class AuthenticateMachineAccessTokenService {
    constructor(
        private readonly accessTokens: MachineAccessTokenVerifierPort,
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort
    ) {}

    async execute(command: unknown): Promise<AuthenticateMachineAccessTokenResult> {
        if (
            command === null ||
            typeof command !== 'object' ||
            Array.isArray(command)
        ) {
            return UNAUTHENTICATED;
        }

        const candidate = command as Record<string, unknown>;

        if (
            typeof candidate.accessToken !== 'string' ||
            !isValidMachineResourceIdentifier(candidate.expectedResource)
        ) {
            return UNAUTHENTICATED;
        }

        let nowSeconds;

        try {
            nowSeconds = this.clock.now();
        } catch {
            return TEMPORARILY_UNAVAILABLE;
        }

        let claims: MachineAccessTokenClaims | undefined;

        try {
            claims = await this.accessTokens.verifyMachineAccessToken(
                candidate.accessToken,
                candidate.expectedResource,
                nowSeconds
            );
        } catch {
            return TEMPORARILY_UNAVAILABLE;
        }

        if (claims === undefined) {
            return UNAUTHENTICATED;
        }

        try {
            return this.unitOfWork.runInTransaction(transaction => {
                const principal = resolveAuthenticatedMachinePrincipal(transaction, claims);

                return principal === undefined
                    ? UNAUTHENTICATED
                    : Object.freeze({ status: 'authenticated' as const, principal });
            });
        } catch {
            return TEMPORARILY_UNAVAILABLE;
        }
    }
}

/**
 * Re-reads the current binding, principal and customer state for a signature-verified token. Shared with the
 * machine decision service so authentication and authorization can never disagree about what is current.
 */
export const resolveAuthenticatedMachinePrincipal = (
    transaction: IamTransactionPort,
    claims: MachineAccessTokenClaims
): AuthenticatedMachinePrincipal | undefined => {
    const binding = transaction.machinePrincipals.findBinding(claims.bindingId);

    if (
        binding === undefined ||
        binding.retiredAtMs !== undefined ||
        binding.servicePrincipalId !== claims.servicePrincipalId
    ) {
        return undefined;
    }

    const principal = transaction.machinePrincipals.findPrincipal(claims.servicePrincipalId);

    if (
        principal === undefined ||
        !principal.isActive ||
        principal.customerStatus !== 'active' ||
        principal.customerId !== binding.customerId
    ) {
        return undefined;
    }

    return Object.freeze({
        servicePrincipalId: claims.servicePrincipalId,
        bindingId: claims.bindingId,
        customerId: principal.customerId,
        resource: claims.resource,
        permissionIds: claims.permissionIds,
        tokenId: claims.tokenId,
    });
};
