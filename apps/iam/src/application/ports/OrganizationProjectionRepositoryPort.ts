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

import type { CustomerId, TenantId } from '../../domain/identifiers';
import type { OrganizationStatus } from '../../domain/organization';

/** Stored projection state of one customer or tenant; the label is display data and never a key. */
export type OrganizationProjectionRecord = Readonly<{
    label: string;
    status: OrganizationStatus;
    sourceRevision: number;
}>;

export type SaveCustomerProjectionInput = Readonly<{
    customerId: CustomerId;
    label: string;
    status: OrganizationStatus;
    sourceRevision: number;
    updatedAtMs: number;
}>;

export type SaveTenantProjectionInput = Readonly<{
    customerId: CustomerId;
    tenantId: TenantId;
    label: string;
    status: OrganizationStatus;
    sourceRevision: number;
    updatedAtMs: number;
}>;

/** Bounds of the tenant quarantine (ADR-097): a source cannot grow it without limit by naming unknown customers. */
export const ORGANIZATION_QUARANTINE_MAX_PER_CUSTOMER = 1_000;
export const ORGANIZATION_QUARANTINE_MAX_TOTAL = 10_000;

/** `stored`: a new or newer event is held; `stale`: the quarantine already holds the same or a newer revision; `full`: a bound was reached. */
export type QuarantineOutcome = 'stored' | 'stale' | 'full';

/** A tenant event waiting for its parent customer; it is not a projection row and can authorize nothing. */
export type QuarantinedTenantEvent = Readonly<{
    tenantId: TenantId;
    /** Source event id, kept to correlate the audit evidence written when the tenant is finally applied. */
    eventId: string;
    label: string;
    status: OrganizationStatus;
    sourceRevision: number;
}>;

/**
 * Transaction-scoped write side of the local Organization projection (`customer_refs`, `tenant_refs`) and its
 * quarantine. The application decides what to apply; the repository only enforces the revision fence at the row
 * level, so a stale write can never replace newer state. Rows are never deleted: a deleted entity stays as its
 * tombstone.
 */
export type OrganizationProjectionRepositoryPort = {
    findCustomer(customerId: CustomerId): OrganizationProjectionRecord | undefined;
    findTenant(customerId: CustomerId, tenantId: TenantId): OrganizationProjectionRecord | undefined;
    /** Inserts or advances the row; throws if a row exists whose revision is not strictly lower. */
    saveCustomer(input: SaveCustomerProjectionInput): void;
    /** Inserts or advances the row, whose parent customer must exist; throws on a stale revision. */
    saveTenant(input: SaveTenantProjectionInput): void;
    /**
     * Keeps the newest source revision of a tenant event whose customer is not projected. Nothing is stored when
     * the quarantine already holds the same or a newer revision for that tenant (`stale`), or when a tenant that is
     * not yet held would exceed the per-customer or the global bound (`full`; replacing a held tenant never grows it).
     */
    quarantineTenant(
        input: Readonly<{
            customerId: CustomerId;
            tenantId: TenantId;
            eventId: string;
            label: string;
            status: OrganizationStatus;
            sourceRevision: number;
            receivedAtMs: number;
        }>
    ): QuarantineOutcome;
    /** Removes and returns the customer's quarantined tenant events, ordered by tenant id. */
    takeQuarantinedTenants(customerId: CustomerId): readonly QuarantinedTenantEvent[];
};
