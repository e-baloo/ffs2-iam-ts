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

import type { CustomerId, MachineClientBindingId, ServicePrincipalId } from '../../domain/identifiers';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import { isValidMachineClientIdentity } from './MachinePrincipalCommandValidation';

export interface VerifiedMachineClientIdentity {
    /** Exact issuer and OAuth client identifier produced by a trusted provider adapter. */
    readonly issuer: string;
    readonly clientIdentifier: string;
}

export interface ResolveMachinePrincipalCommand {
    /** Must be supplied only after an upstream provider adapter verifies client credentials. */
    readonly verifiedClientIdentity: VerifiedMachineClientIdentity;
}

export type MachinePrincipalResolution =
    | {
          readonly status: 'resolved';
          readonly servicePrincipalId: ServicePrincipalId;
          readonly bindingId: MachineClientBindingId;
          readonly customerId: CustomerId;
      }
    | { readonly status: 'unavailable' };

const UNAVAILABLE = Object.freeze({ status: 'unavailable' as const });

/**
 * Resolves a provider-verified exact client identity to current IAM machine state.
 * This service does not authenticate credentials, verify provider claims, authorize an operation, or issue tokens.
 * Unknown, retired, disabled, or customer-blocked identities share one result.
 */
export class ResolveMachinePrincipalService {
    constructor(private readonly unitOfWork: IamUnitOfWorkPort) {}

    execute(command: ResolveMachinePrincipalCommand): MachinePrincipalResolution {
        const identity = readVerifiedMachineClientIdentity(command?.verifiedClientIdentity);

        if (identity === undefined) {
            throw new TypeError('Machine principal resolution command is invalid.');
        }

        return this.unitOfWork.runInTransaction(transaction => {
            const bindingId = transaction.machinePrincipals.findBindingIdByClientIdentity(
                identity.issuer,
                identity.clientIdentifier
            );

            if (bindingId === undefined) {
                return UNAVAILABLE;
            }

            const binding = transaction.machinePrincipals.findBinding(bindingId);

            if (binding === undefined || binding.retiredAtMs !== undefined) {
                return UNAVAILABLE;
            }

            const principal = transaction.machinePrincipals.findPrincipal(binding.servicePrincipalId);

            if (
                principal === undefined ||
                !principal.isActive ||
                principal.customerStatus !== 'active' ||
                principal.customerId !== binding.customerId
            ) {
                return UNAVAILABLE;
            }

            return Object.freeze({
                status: 'resolved' as const,
                servicePrincipalId: principal.servicePrincipalId,
                bindingId: binding.bindingId,
                customerId: principal.customerId,
            });
        });
    }
}

const readVerifiedMachineClientIdentity = (value: unknown): VerifiedMachineClientIdentity | undefined => {
    if (value === null || typeof value !== 'object') {
        return undefined;
    }

    const candidate = value as Record<string, unknown>;

    if (
        typeof candidate.issuer !== 'string' ||
        typeof candidate.clientIdentifier !== 'string' ||
        !isValidMachineClientIdentity(candidate.issuer, candidate.clientIdentifier)
    ) {
        return undefined;
    }

    return Object.freeze({ issuer: candidate.issuer, clientIdentifier: candidate.clientIdentifier });
};
