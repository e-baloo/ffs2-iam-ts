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
import { parseCustomerId } from '../../../domain/identifiers';
import type {
    CustomerSelectionContext,
    CustomerSelectionContextCreation,
    CustomerSelectionContextLookup,
    CustomerHumanAssuranceProfile,
    CustomerSelectionOption,
    CustomerSelectionRepositoryPort,
} from '../../../application/ports/CustomerSelectionRepositoryPort';
import type { NumberedPage } from '../../../application/ports/OrganizationDirectoryPort';
import { AuthenticationProofV1Schema } from '../../../application/authentication/AuthenticationProof';
import { SelectionCredentialDigestSchema } from '../../../types/SelectionCredentialDigest';
import { UuidV7Schema, parseUuidV7 } from '../../../types/UuidV7';
import {
    CUSTOMER_SELECTION_CONTEXT_MAX_TTL_MS,
    CUSTOMER_SELECTION_CONTEXT_MIN_TTL_MS,
} from '../../../application/ports/CustomerSelectionRepositoryPort';

interface EligibleCustomerRow {
    readonly customer_id: string;
    readonly label: string;
}

interface CountRow {
    readonly total_items: number;
}

interface SelectionContextRow {
    readonly context_id: string;
    readonly user_id: string;
    readonly issuer: string;
    readonly subject: string;
    readonly connection_id: string;
    readonly user_security_epoch: number;
    readonly proof_version: number;
    readonly proof_method: string;
    readonly proof_user_verified: number;
    readonly authenticated_at_ms: number;
    readonly timestamp_precision_ms: number;
    readonly created_at_ms: number;
    readonly expires_at_ms: number;
}

const ELIGIBLE_CUSTOMER_QUERY = `
    FROM users
    INNER JOIN external_identities
        ON external_identities.user_id = users.user_id
        AND external_identities.issuer = ?
        AND external_identities.subject = ?
    INNER JOIN customer_memberships
        ON customer_memberships.user_id = users.user_id
        AND customer_memberships.status = 'active'
    INNER JOIN customer_refs
        ON customer_refs.customer_id = customer_memberships.customer_id
        AND customer_refs.status = 'active'
    INNER JOIN customer_oidc_connection_approvals
        ON customer_oidc_connection_approvals.customer_id = customer_refs.customer_id
        AND customer_oidc_connection_approvals.connection_id = ?
        AND customer_oidc_connection_approvals.issuer = ?
        AND customer_oidc_connection_approvals.status = 'active'
    INNER JOIN customer_human_authentication_policies
        ON customer_human_authentication_policies.customer_id = customer_refs.customer_id
        AND customer_human_authentication_policies.required_assurance_profile = ?
        AND customer_human_authentication_policies.status = 'active'
    WHERE users.user_id = ?
        AND users.status = 'active'
`;

/** SQLite repository; approvals and assurance policies must be explicitly present and active. */
export class SqliteCustomerSelectionRepository implements CustomerSelectionRepositoryPort {
    constructor(private readonly connection: Database.Database) {}

    createPendingContext(input: CustomerSelectionContextCreation): boolean {
        const context = validateContextCreation(input);
        const result = this.connection.prepare(`
            INSERT INTO customer_selection_contexts (
                ticket_digest,
                browser_binding_digest,
                context_id,
                user_id,
                issuer,
                subject,
                connection_id,
                user_security_epoch,
                proof_version,
                proof_method,
                proof_user_verified,
                authenticated_at_ms,
                timestamp_precision_ms,
                created_at_ms,
                expires_at_ms,
                status,
                consumed_at_ms
            )
            SELECT
                ?,
                ?,
                ?,
                users.user_id,
                ?,
                ?,
                ?,
                ?,
                ?,
                ?,
                ?,
                ?,
                ?,
                ?,
                ?,
                'pending',
                NULL
            FROM users
            INNER JOIN external_identities
                ON external_identities.user_id = users.user_id
                AND external_identities.issuer = ?
                AND external_identities.subject = ?
            WHERE users.user_id = ?
                AND users.status = 'active'
                AND users.security_epoch = ?
        `).run(
            context.ticketDigest,
            context.browserBindingDigest,
            context.contextId,
            context.issuer,
            context.subject,
            context.connectionId,
            context.userSecurityEpoch,
            context.authenticationEvidence.proof.version,
            context.authenticationEvidence.proof.method,
            context.authenticationEvidence.proof.uv ? 1 : 0,
            context.authenticationEvidence.proof.authenticated_at_ms,
            context.authenticationEvidence.timestampPrecisionMs,
            context.createdAtMs,
            context.expiresAtMs,
            context.issuer,
            context.subject,
            context.userId,
            context.userSecurityEpoch
        );

        return result.changes === 1;
    }

    findPendingContext(input: CustomerSelectionContextLookup): CustomerSelectionContext | undefined {
        const lookup = validateContextLookup(input);
        const row = this.connection
            .prepare(`
                SELECT
                    selection.context_id,
                    selection.user_id,
                    selection.issuer,
                    selection.subject,
                    selection.connection_id,
                    selection.user_security_epoch,
                    selection.proof_version,
                    selection.proof_method,
                    selection.proof_user_verified,
                    selection.authenticated_at_ms,
                    selection.timestamp_precision_ms,
                    selection.created_at_ms,
                    selection.expires_at_ms
                FROM customer_selection_contexts AS selection
                INNER JOIN users
                    ON users.user_id = selection.user_id
                    AND users.status = 'active'
                    AND users.security_epoch = selection.user_security_epoch
                INNER JOIN external_identities
                    ON external_identities.user_id = selection.user_id
                    AND external_identities.issuer = selection.issuer
                    AND external_identities.subject = selection.subject
                WHERE selection.ticket_digest = ?
                    AND selection.browser_binding_digest = ?
                    AND selection.status = 'pending'
                    AND selection.context_id IS NOT NULL
                    AND selection.created_at_ms <= ?
                    AND selection.expires_at_ms > ?
            `)
            .get(lookup.ticketDigest, lookup.browserBindingDigest, lookup.nowMs, lookup.nowMs) as
            | SelectionContextRow
            | undefined;

        return row === undefined ? undefined : mapSelectionContext(row);
    }

    finishPendingContext(
        input: CustomerSelectionContextLookup & { readonly outcome: 'confirmed' | 'cancelled' }
    ): CustomerSelectionContext | undefined {
        const lookup = validateContextLookup(input);

        if (input.outcome !== 'confirmed' && input.outcome !== 'cancelled') {
            throw new TypeError('Customer selection context outcome is invalid.');
        }

        const row = this.connection
            .prepare(`
                UPDATE customer_selection_contexts
                SET status = ?, consumed_at_ms = ?
                WHERE ticket_digest = ?
                    AND browser_binding_digest = ?
                    AND status = 'pending'
                    AND context_id IS NOT NULL
                    AND created_at_ms <= ?
                    AND expires_at_ms > ?
                    AND EXISTS (
                        SELECT 1 FROM users
                        WHERE users.user_id = customer_selection_contexts.user_id
                            AND users.status = 'active'
                            AND users.security_epoch = customer_selection_contexts.user_security_epoch
                    )
                    AND EXISTS (
                        SELECT 1 FROM external_identities
                        WHERE external_identities.user_id = customer_selection_contexts.user_id
                            AND external_identities.issuer = customer_selection_contexts.issuer
                            AND external_identities.subject = customer_selection_contexts.subject
                    )
                RETURNING
                    context_id,
                    user_id,
                    issuer,
                    subject,
                    connection_id,
                    user_security_epoch,
                    proof_version,
                    proof_method,
                    proof_user_verified,
                    authenticated_at_ms,
                    timestamp_precision_ms,
                    created_at_ms,
                    expires_at_ms
            `)
            .get(
                input.outcome,
                lookup.nowMs,
                lookup.ticketDigest,
                lookup.browserBindingDigest,
                lookup.nowMs,
                lookup.nowMs
            ) as SelectionContextRow | undefined;

        return row === undefined ? undefined : mapSelectionContext(row);
    }

    listEligibleCustomers(input: {
        readonly userId: string;
        readonly issuer: string;
        readonly subject: string;
        readonly connectionId: string;
        readonly assuranceProfile: CustomerHumanAssuranceProfile;
        readonly page: number;
        readonly pageSize: number;
    }): NumberedPage<CustomerSelectionOption> {
        const offset = (input.page - 1) * input.pageSize;
        const endOffset = offset + input.pageSize;

        if (
            input.userId.length === 0 ||
            input.issuer.length === 0 ||
            input.subject.length === 0 ||
            input.connectionId.length === 0 ||
            input.connectionId.length > 128 ||
            input.connectionId !== input.connectionId.trim() ||
            !Number.isSafeInteger(input.page) ||
            input.page < 1 ||
            !Number.isSafeInteger(input.pageSize) ||
            input.pageSize < 10 ||
            input.pageSize > 100 ||
            !Number.isSafeInteger(offset) ||
            !Number.isSafeInteger(endOffset)
        ) {
            throw new TypeError('Eligible-customer query is invalid.');
        }

        const count = this.connection
            .prepare(`SELECT count(*) AS total_items ${ELIGIBLE_CUSTOMER_QUERY}`)
            .get(input.issuer, input.subject, input.connectionId, input.issuer, input.assuranceProfile, input.userId) as CountRow;
        const rows = this.connection
            .prepare(
                `SELECT customer_refs.customer_id, customer_refs.label ${ELIGIBLE_CUSTOMER_QUERY}
                ORDER BY customer_refs.customer_id ASC
                LIMIT ? OFFSET ?`
            )
            .all(
                input.issuer,
                input.subject,
                input.connectionId,
                input.issuer,
                input.assuranceProfile,
                input.userId,
                input.pageSize,
                offset
            ) as EligibleCustomerRow[];

        if (!Number.isSafeInteger(count.total_items) || count.total_items < 0) {
            throw new RangeError('Eligible-customer count exceeds the safe integer range.');
        }

        return Object.freeze({
            items: Object.freeze(
                rows.map(row => Object.freeze({ id: parseCustomerId(row.customer_id), label: row.label }))
            ),
            pagination: Object.freeze({
                page: input.page,
                page_size: input.pageSize,
                total_items: count.total_items,
                total_pages: Math.ceil(count.total_items / input.pageSize),
            }),
        });
    }

    isEligibleCustomer(input: {
        readonly userId: string;
        readonly issuer: string;
        readonly subject: string;
        readonly connectionId: string;
        readonly assuranceProfile: CustomerHumanAssuranceProfile;
        readonly customerId: CustomerSelectionOption['id'];
    }): boolean {
        const customerId = parseCustomerId(input.customerId);

        if (
            input.userId.length === 0 ||
            input.issuer.length === 0 ||
            input.subject.length === 0 ||
            input.connectionId.length === 0 ||
            input.connectionId.length > 128 ||
            input.connectionId !== input.connectionId.trim() ||
            input.issuer.length === 0
        ) {
            throw new TypeError('Eligible-customer query is invalid.');
        }

        const row = this.connection
            .prepare(`
                SELECT 1 AS eligible ${ELIGIBLE_CUSTOMER_QUERY}
                    AND customer_refs.customer_id = ?
                LIMIT 1
            `)
            .get(
                input.issuer,
                input.subject,
                input.connectionId,
                input.issuer,
                input.assuranceProfile,
                input.userId,
                customerId
            );

        return row !== undefined;
    }

    isEligibleCustomerForSession(input: {
        readonly userId: string;
        readonly connectionId: string;
        readonly issuer: string;
        readonly assuranceProfile: CustomerHumanAssuranceProfile;
        readonly customerId: CustomerSelectionOption['id'];
    }): boolean {
        const customerId = parseCustomerId(input.customerId);

        if (
            input.userId.length === 0 ||
            input.connectionId.length === 0 ||
            input.connectionId.length > 128 ||
            input.connectionId !== input.connectionId.trim() ||
            input.issuer.length === 0
        ) {
            throw new TypeError('Eligible-customer query is invalid.');
        }

        const row = this.connection
            .prepare(`
                SELECT 1 AS eligible
                FROM users
                INNER JOIN customer_memberships
                    ON customer_memberships.user_id = users.user_id
                    AND customer_memberships.status = 'active'
                INNER JOIN customer_refs
                    ON customer_refs.customer_id = customer_memberships.customer_id
                    AND customer_refs.status = 'active'
                INNER JOIN customer_oidc_connection_approvals
                    ON customer_oidc_connection_approvals.customer_id = customer_refs.customer_id
                    AND customer_oidc_connection_approvals.connection_id = ?
                    AND customer_oidc_connection_approvals.issuer = ?
                    AND customer_oidc_connection_approvals.status = 'active'
                INNER JOIN customer_human_authentication_policies
                    ON customer_human_authentication_policies.customer_id = customer_refs.customer_id
                    AND customer_human_authentication_policies.required_assurance_profile = ?
                    AND customer_human_authentication_policies.status = 'active'
                WHERE users.user_id = ?
                    AND users.status = 'active'
                    AND customer_refs.customer_id = ?
                LIMIT 1
            `)
            .get(input.connectionId, input.issuer, input.assuranceProfile, input.userId, customerId);

        return row !== undefined;
    }
}

const validateContextCreation = (input: CustomerSelectionContextCreation): CustomerSelectionContextCreation => {
    const contextId = UuidV7Schema.safeParse(input.contextId);
    const ticketDigest = SelectionCredentialDigestSchema.safeParse(input.ticketDigest);
    const browserBindingDigest = SelectionCredentialDigestSchema.safeParse(input.browserBindingDigest);
    const proof = AuthenticationProofV1Schema.safeParse(input.authenticationEvidence?.proof);
    const evidencePrecision = input.authenticationEvidence?.timestampPrecisionMs;
    const lifetimeMs = input.expiresAtMs - input.createdAtMs;

    if (
        !contextId.success ||
        !ticketDigest.success ||
        !browserBindingDigest.success ||
        ticketDigest.data === browserBindingDigest.data ||
        input.userId.length === 0 ||
        input.issuer.length === 0 ||
        input.subject.length === 0 ||
        input.connectionId.length === 0 ||
        input.connectionId.length > 128 ||
        input.connectionId !== input.connectionId.trim() ||
        !Number.isSafeInteger(input.userSecurityEpoch) ||
        input.userSecurityEpoch < 0 ||
        !proof.success ||
        !Number.isSafeInteger(evidencePrecision) ||
        (evidencePrecision as number) < 1 ||
        !Number.isSafeInteger(input.createdAtMs) ||
        input.createdAtMs < 0 ||
        !Number.isSafeInteger(input.expiresAtMs) ||
        !Number.isSafeInteger(lifetimeMs) ||
        lifetimeMs < CUSTOMER_SELECTION_CONTEXT_MIN_TTL_MS ||
        lifetimeMs > CUSTOMER_SELECTION_CONTEXT_MAX_TTL_MS
    ) {
        throw new TypeError('Customer selection context is invalid.');
    }

    return Object.freeze({
        ...input,
        contextId: contextId.data,
        ticketDigest: ticketDigest.data,
        browserBindingDigest: browserBindingDigest.data,
        authenticationEvidence: Object.freeze({
            proof: Object.freeze(proof.data),
            timestampPrecisionMs: evidencePrecision as number,
        }),
    });
};

const validateContextLookup = (input: CustomerSelectionContextLookup): CustomerSelectionContextLookup => {
    const ticketDigest = SelectionCredentialDigestSchema.safeParse(input.ticketDigest);
    const browserBindingDigest = SelectionCredentialDigestSchema.safeParse(input.browserBindingDigest);

    if (
        !ticketDigest.success ||
        !browserBindingDigest.success ||
        ticketDigest.data === browserBindingDigest.data ||
        !Number.isSafeInteger(input.nowMs) ||
        input.nowMs < 0
    ) {
        throw new TypeError('Customer selection context lookup is invalid.');
    }

    return Object.freeze({
        ticketDigest: ticketDigest.data,
        browserBindingDigest: browserBindingDigest.data,
        nowMs: input.nowMs,
    });
};

const mapSelectionContext = (row: SelectionContextRow): CustomerSelectionContext =>
    Object.freeze({
        contextId: parseUuidV7(row.context_id),
        userId: row.user_id,
        issuer: row.issuer,
        subject: row.subject,
        connectionId: row.connection_id,
        userSecurityEpoch: row.user_security_epoch,
        authenticationEvidence: Object.freeze({
            proof: Object.freeze(
                AuthenticationProofV1Schema.parse({
                    version: row.proof_version,
                    method: row.proof_method,
                    uv: row.proof_user_verified === 1,
                    authenticated_at_ms: row.authenticated_at_ms,
                })
            ),
            timestampPrecisionMs: row.timestamp_precision_ms,
        }),
        createdAtMs: row.created_at_ms,
        expiresAtMs: row.expires_at_ms,
    });
