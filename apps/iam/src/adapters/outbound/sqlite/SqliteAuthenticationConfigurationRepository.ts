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
import type { CustomerId } from '../../../domain/identifiers';
import type {
    AuthenticationConfigurationRepositoryPort,
    AuthenticationConfigurationState,
} from '../../../application/ports/AuthenticationConfigurationRepositoryPort';
import type { CustomerHumanAssuranceProfile } from '../../../application/ports/CustomerSelectionRepositoryPort';

type ApprovalRow = { readonly issuer: string; readonly status: AuthenticationConfigurationState };
type PolicyRow = {
    readonly required_assurance_profile: CustomerHumanAssuranceProfile;
    readonly status: AuthenticationConfigurationState;
};

/** SQLite mapping for the approval and assurance-policy rows created by migration 009. */
export class SqliteAuthenticationConfigurationRepository implements AuthenticationConfigurationRepositoryPort {
    constructor(private readonly connection: Database.Database) {}

    setConnectionApproval(
        input: Parameters<AuthenticationConfigurationRepositoryPort['setConnectionApproval']>[0]
    ): 'changed' | 'unchanged' {
        const current = this.connection
            .prepare(
                'SELECT issuer, status FROM customer_oidc_connection_approvals WHERE customer_id = ? AND connection_id = ?'
            )
            .get(input.customerId, input.connectionId) as ApprovalRow | undefined;

        if (current === undefined) {
            if (input.status === 'revoked') {
                return 'unchanged';
            }

            this.connection
                .prepare(
                    `INSERT INTO customer_oidc_connection_approvals
                        (customer_id, connection_id, issuer, status, created_at_ms, updated_at_ms)
                     VALUES (?, ?, ?, 'active', ?, ?)`
                )
                .run(input.customerId, input.connectionId, input.issuer, input.atMs, input.atMs);

            return 'changed';
        }

        // Revoking never rewrites the pinned issuer; activating pins the configured one again.
        const issuer = input.status === 'active' ? input.issuer : current.issuer;

        if (current.status === input.status && current.issuer === issuer) {
            return 'unchanged';
        }

        this.connection
            .prepare(
                `UPDATE customer_oidc_connection_approvals
                 SET issuer = ?, status = ?, updated_at_ms = MAX(updated_at_ms, ?)
                 WHERE customer_id = ? AND connection_id = ?`
            )
            .run(issuer, input.status, input.atMs, input.customerId, input.connectionId);

        return 'changed';
    }

    setAssurancePolicy(
        input: Parameters<AuthenticationConfigurationRepositoryPort['setAssurancePolicy']>[0]
    ): 'changed' | 'unchanged' {
        const current = this.connection
            .prepare(
                'SELECT required_assurance_profile, status FROM customer_human_authentication_policies WHERE customer_id = ?'
            )
            .get(input.customerId) as PolicyRow | undefined;

        if (current === undefined) {
            if (input.status === 'revoked') {
                return 'unchanged';
            }

            this.connection
                .prepare(
                    `INSERT INTO customer_human_authentication_policies
                        (customer_id, required_assurance_profile, status, created_at_ms, updated_at_ms)
                     VALUES (?, ?, 'active', ?, ?)`
                )
                .run(input.customerId, input.profile, input.atMs, input.atMs);

            return 'changed';
        }

        if (current.status === input.status && current.required_assurance_profile === input.profile) {
            return 'unchanged';
        }

        this.connection
            .prepare(
                `UPDATE customer_human_authentication_policies
                 SET required_assurance_profile = ?, status = ?, updated_at_ms = MAX(updated_at_ms, ?)
                 WHERE customer_id = ?`
            )
            .run(input.profile, input.status, input.atMs, input.customerId);

        return 'changed';
    }
}
