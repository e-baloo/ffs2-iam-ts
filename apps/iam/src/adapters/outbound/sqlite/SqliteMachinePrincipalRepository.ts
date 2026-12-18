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

import type Database from 'better-sqlite3';
import {
    parseCustomerId,
    parseMachineClientBindingId,
    parseServicePrincipalId,
    type CustomerId,
    type MachineClientBindingId,
    type ServicePrincipalId,
} from '../../../domain/identifiers';
import type { OrganizationStatus } from '../../../domain/organization';
import type {
    MachineClientBindingRecord,
    MachinePrincipalPageQuery,
    MachinePrincipalRecord,
    MachinePrincipalRepositoryPort,
    MachinePrincipalSummary,
} from '../../../application/ports/MachinePrincipalRepositoryPort';

type PrincipalRow = {
    readonly service_principal_id: string;
    readonly customer_id: string;
    readonly is_active: number;
    readonly customer_status: OrganizationStatus;
};

type BindingRow = {
    readonly binding_id: string;
    readonly service_principal_id: string;
    readonly customer_id: string;
    readonly issuer: string;
    readonly client_identifier: string;
    readonly created_at_ms: number;
    readonly retired_at_ms: number | null;
};

type SummaryRow = {
    readonly service_principal_id: string;
    readonly customer_id: string;
    readonly is_active: number;
    readonly created_at_ms: number;
    readonly active_binding_count: number;
};

type BindingIdRow = {
    readonly binding_id: string;
};

type CountRow = {
    readonly count: number;
};

/** SQLite mapping for machine principals and exact issuer/client-identifier bindings. */
export class SqliteMachinePrincipalRepository implements MachinePrincipalRepositoryPort {
    constructor(private readonly connection: Database.Database) {}

    findPrincipal(servicePrincipalId: ServicePrincipalId): MachinePrincipalRecord | undefined {
        const row = this.connection.prepare(`
            SELECT service_principals.service_principal_id,
                   service_principals.customer_id,
                   service_principals.is_active,
                   customer_refs.status AS customer_status
            FROM service_principals
            INNER JOIN customer_refs ON customer_refs.customer_id = service_principals.customer_id
            WHERE service_principals.service_principal_id = ?
        `).get(servicePrincipalId) as PrincipalRow | undefined;

        return row === undefined
            ? undefined
            : Object.freeze({
                  servicePrincipalId: parseServicePrincipalId(row.service_principal_id),
                  customerId: parseCustomerId(row.customer_id),
                  isActive: row.is_active === 1,
                  customerStatus: row.customer_status,
              });
    }

    findBinding(bindingId: MachineClientBindingId): MachineClientBindingRecord | undefined {
        const row = this.connection.prepare(`
            SELECT machine_client_bindings.binding_id,
                   machine_client_bindings.service_principal_id,
                   service_principals.customer_id,
                   machine_client_bindings.issuer,
                   machine_client_bindings.client_identifier,
                   machine_client_bindings.created_at_ms,
                   machine_client_bindings.retired_at_ms
            FROM machine_client_bindings
            INNER JOIN service_principals
                ON service_principals.service_principal_id = machine_client_bindings.service_principal_id
            WHERE machine_client_bindings.binding_id = ?
        `).get(bindingId) as BindingRow | undefined;

        return row === undefined ? undefined : mapBindingRow(row);
    }

    findBindingIdByClientIdentity(issuer: string, clientIdentifier: string): MachineClientBindingId | undefined {
        const row = this.connection.prepare(`
            SELECT binding_id
            FROM machine_client_bindings
            WHERE issuer = ? AND client_identifier = ?
        `).get(issuer, clientIdentifier) as BindingIdRow | undefined;

        return row === undefined ? undefined : parseMachineClientBindingId(row.binding_id);
    }

    countActiveBindings(servicePrincipalId: ServicePrincipalId): number {
        const row = this.connection.prepare(`
            SELECT count(*) AS count
            FROM machine_client_bindings
            WHERE service_principal_id = ? AND retired_at_ms IS NULL
        `).get(servicePrincipalId) as CountRow;

        if (!Number.isSafeInteger(row.count) || row.count < 0) {
            throw new TypeError('Machine binding count is invalid.');
        }

        return row.count;
    }

    createPrincipal(
        servicePrincipalId: ServicePrincipalId,
        customerId: CustomerId,
        createdAtMs: number
    ): void {
        validateTimestamp(createdAtMs);
        this.connection.prepare(`
            INSERT INTO service_principals (
                service_principal_id, customer_id, is_active, created_at_ms, updated_at_ms
            ) VALUES (?, ?, 1, ?, ?)
        `).run(servicePrincipalId, customerId, createdAtMs, createdAtMs);
    }

    createBinding(input: Readonly<{
        bindingId: MachineClientBindingId;
        servicePrincipalId: ServicePrincipalId;
        issuer: string;
        clientIdentifier: string;
        createdAtMs: number;
    }>): void {
        validateTimestamp(input.createdAtMs);
        validateClientIdentity(input.issuer, input.clientIdentifier);
        this.connection.prepare(`
            INSERT INTO machine_client_bindings (
                binding_id, service_principal_id, issuer, client_identifier, created_at_ms
            ) VALUES (?, ?, ?, ?, ?)
        `).run(
            input.bindingId,
            input.servicePrincipalId,
            input.issuer,
            input.clientIdentifier,
            input.createdAtMs
        );
    }

    listPrincipals(
        customerId: CustomerId,
        query: MachinePrincipalPageQuery
    ): Readonly<{ items: readonly MachinePrincipalSummary[]; totalItems: number }> {
        assertPageQuery(query);
        const total = this.connection.prepare(
            'SELECT count(*) AS count FROM service_principals WHERE customer_id = ?'
        ).get(customerId) as CountRow;
        const rows = this.connection.prepare(`
            ${SUMMARY_SELECT}
            WHERE p.customer_id = ?
            ORDER BY p.created_at_ms, p.service_principal_id
            LIMIT ? OFFSET ?
        `).all(customerId, query.limit, query.offset) as readonly SummaryRow[];

        return Object.freeze({ items: Object.freeze(rows.map(mapSummaryRow)), totalItems: total.count });
    }

    findPrincipalSummary(servicePrincipalId: ServicePrincipalId): MachinePrincipalSummary | undefined {
        const row = this.connection.prepare(`
            ${SUMMARY_SELECT}
            WHERE p.service_principal_id = ?
        `).get(servicePrincipalId) as SummaryRow | undefined;

        return row === undefined ? undefined : mapSummaryRow(row);
    }

    listBindings(
        servicePrincipalId: ServicePrincipalId,
        query: MachinePrincipalPageQuery
    ): Readonly<{ items: readonly MachineClientBindingRecord[]; totalItems: number }> {
        assertPageQuery(query);
        const total = this.connection.prepare(
            'SELECT count(*) AS count FROM machine_client_bindings WHERE service_principal_id = ?'
        ).get(servicePrincipalId) as CountRow;
        const rows = this.connection.prepare(`
            SELECT b.binding_id, b.service_principal_id, p.customer_id, b.issuer, b.client_identifier,
                   b.created_at_ms, b.retired_at_ms
            FROM machine_client_bindings b
            INNER JOIN service_principals p ON p.service_principal_id = b.service_principal_id
            WHERE b.service_principal_id = ?
            ORDER BY b.created_at_ms, b.binding_id
            LIMIT ? OFFSET ?
        `).all(servicePrincipalId, query.limit, query.offset) as readonly BindingRow[];

        return Object.freeze({ items: Object.freeze(rows.map(mapBindingRow)), totalItems: total.count });
    }

    listActiveBindingIds(servicePrincipalId: ServicePrincipalId): readonly MachineClientBindingId[] {
        const rows = this.connection.prepare(`
            SELECT binding_id
            FROM machine_client_bindings
            WHERE service_principal_id = ? AND retired_at_ms IS NULL
            ORDER BY created_at_ms, binding_id
        `).all(servicePrincipalId) as readonly BindingIdRow[];

        return Object.freeze(rows.map(row => parseMachineClientBindingId(row.binding_id)));
    }

    deactivatePrincipal(servicePrincipalId: ServicePrincipalId, deactivatedAtMs: number): boolean {
        validateTimestamp(deactivatedAtMs);

        return this.connection.prepare(`
            UPDATE service_principals
            SET is_active = 0, updated_at_ms = max(created_at_ms, ?)
            WHERE service_principal_id = ? AND is_active = 1
        `).run(deactivatedAtMs, servicePrincipalId).changes === 1;
    }

    retireBinding(
        bindingId: MachineClientBindingId,
        servicePrincipalId: ServicePrincipalId,
        retiredAtMs: number
    ): boolean {
        validateTimestamp(retiredAtMs);
        return this.connection.prepare(`
            UPDATE machine_client_bindings
            SET retired_at_ms = max(created_at_ms, ?)
            WHERE binding_id = ?
                AND service_principal_id = ?
                AND retired_at_ms IS NULL
        `).run(retiredAtMs, bindingId, servicePrincipalId).changes === 1;
    }
}

const SUMMARY_SELECT = `
    SELECT p.service_principal_id, p.customer_id, p.is_active, p.created_at_ms,
           (SELECT count(*) FROM machine_client_bindings b
            WHERE b.service_principal_id = p.service_principal_id AND b.retired_at_ms IS NULL) AS active_binding_count
    FROM service_principals p`;

const mapSummaryRow = (row: SummaryRow): MachinePrincipalSummary =>
    Object.freeze({
        servicePrincipalId: parseServicePrincipalId(row.service_principal_id),
        customerId: parseCustomerId(row.customer_id),
        isActive: row.is_active === 1,
        createdAtMs: row.created_at_ms,
        activeBindingCount: row.active_binding_count,
    });

const assertPageQuery = (query: MachinePrincipalPageQuery): void => {
    if (
        !Number.isSafeInteger(query.offset) ||
        query.offset < 0 ||
        !Number.isSafeInteger(query.limit) ||
        query.limit < 1 ||
        query.limit > 100
    ) {
        throw new TypeError('Machine principal page query is invalid.');
    }
};

const mapBindingRow = (row: BindingRow): MachineClientBindingRecord =>
    Object.freeze({
        bindingId: parseMachineClientBindingId(row.binding_id),
        servicePrincipalId: parseServicePrincipalId(row.service_principal_id),
        customerId: parseCustomerId(row.customer_id),
        issuer: row.issuer,
        clientIdentifier: row.client_identifier,
        createdAtMs: row.created_at_ms,
        ...(row.retired_at_ms === null ? {} : { retiredAtMs: row.retired_at_ms }),
    });

const validateClientIdentity = (issuer: string, clientIdentifier: string): void => {
    if (
        issuer.length === 0 ||
        issuer.trim().length === 0 ||
        issuer.includes('\0') ||
        clientIdentifier.length === 0 ||
        clientIdentifier.trim().length === 0 ||
        clientIdentifier.includes('\0')
    ) {
        throw new TypeError('Machine client identity is invalid.');
    }
};

const validateTimestamp = (timestamp: number): void => {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
        throw new TypeError('Machine principal timestamp is invalid.');
    }
};
