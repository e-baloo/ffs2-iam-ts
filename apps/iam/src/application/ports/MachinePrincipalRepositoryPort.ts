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

export type MachinePrincipalRecord = {
    readonly servicePrincipalId: ServicePrincipalId;
    readonly customerId: CustomerId;
    readonly isActive: boolean;
    readonly customerStatus: OrganizationStatus;
};

export type MachineClientBindingRecord = {
    readonly bindingId: MachineClientBindingId;
    readonly servicePrincipalId: ServicePrincipalId;
    readonly customerId: CustomerId;
    readonly issuer: string;
    readonly clientIdentifier: string;
    readonly createdAtMs: number;
    readonly retiredAtMs?: number;
};

export type MachinePrincipalPageQuery = Readonly<{ offset: number; limit: number }>;

/** A principal as an operator reads it: never includes client identities, which are a separate bounded page. */
export type MachinePrincipalSummary = {
    readonly servicePrincipalId: ServicePrincipalId;
    readonly customerId: CustomerId;
    readonly isActive: boolean;
    readonly createdAtMs: number;
    readonly activeBindingCount: number;
};

/** Transaction-scoped persistence for customer-bound machine principals and exact OAuth client identities. */
export type MachinePrincipalRepositoryPort = {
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
    /** IDs of the bindings that are not retired, ordered by creation time then ID (two at most). */
    listActiveBindingIds(servicePrincipalId: ServicePrincipalId): readonly MachineClientBindingId[];
    /** Terminally deactivates a still-active principal; `false` when it is absent or already inactive. */
    deactivatePrincipal(servicePrincipalId: ServicePrincipalId, deactivatedAtMs: number): boolean;
    /** Principals of one customer ordered by creation time then ID; an unknown customer has none. */
    listPrincipals(
        customerId: CustomerId,
        query: MachinePrincipalPageQuery
    ): Readonly<{ items: readonly MachinePrincipalSummary[]; totalItems: number }>;
    findPrincipalSummary(servicePrincipalId: ServicePrincipalId): MachinePrincipalSummary | undefined;
    /** Every binding of a principal, retired ones included (they are never deleted), ordered by creation time then ID. */
    listBindings(
        servicePrincipalId: ServicePrincipalId,
        query: MachinePrincipalPageQuery
    ): Readonly<{ items: readonly MachineClientBindingRecord[]; totalItems: number }>;
};
