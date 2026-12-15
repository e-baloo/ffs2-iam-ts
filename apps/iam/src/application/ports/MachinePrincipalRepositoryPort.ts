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
import type { OrganizationStatus } from '../../domain/organization';

export interface MachinePrincipalRecord {
    readonly servicePrincipalId: ServicePrincipalId;
    readonly customerId: CustomerId;
    readonly isActive: boolean;
    readonly customerStatus: OrganizationStatus;
}

export interface MachineClientBindingRecord {
    readonly bindingId: MachineClientBindingId;
    readonly servicePrincipalId: ServicePrincipalId;
    readonly customerId: CustomerId;
    readonly issuer: string;
    readonly clientIdentifier: string;
    readonly createdAtMs: number;
    readonly retiredAtMs?: number;
}

/** Transaction-scoped persistence for customer-bound machine principals and exact OAuth client identities. */
export interface MachinePrincipalRepositoryPort {
    findPrincipal(servicePrincipalId: ServicePrincipalId): MachinePrincipalRecord | undefined;
    findBinding(bindingId: MachineClientBindingId): MachineClientBindingRecord | undefined;
    findBindingIdByClientIdentity(issuer: string, clientIdentifier: string): MachineClientBindingId | undefined;
    countActiveBindings(servicePrincipalId: ServicePrincipalId): number;
    createPrincipal(
        servicePrincipalId: ServicePrincipalId,
        customerId: CustomerId,
        createdAtMs: number
    ): void;
    createBinding(input: Readonly<{
        bindingId: MachineClientBindingId;
        servicePrincipalId: ServicePrincipalId;
        issuer: string;
        clientIdentifier: string;
        createdAtMs: number;
    }>): void;
    retireBinding(
        bindingId: MachineClientBindingId,
        servicePrincipalId: ServicePrincipalId,
        retiredAtMs: number
    ): boolean;
}
