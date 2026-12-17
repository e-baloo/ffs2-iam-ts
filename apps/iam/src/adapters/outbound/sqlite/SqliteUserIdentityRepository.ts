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
import type {
    ActiveExternalIdentity,
    ExternalIdentityReference,
    UserIdentityRepositoryPort,
    UserSecurityEpoch,
    UserStatus,
} from '../../../application/ports/IamTransactionPort';

type UserStatusRow = {
    readonly status: UserStatus;
};

type UserSecurityEpochRow = {
    readonly security_epoch: number;
};

type ActiveExternalIdentityRow = {
    readonly user_id: string;
    readonly subject: string;
    readonly security_epoch: number;
};

type ExternalIdentityRow = {
    readonly user_id: string;
};

/** Explicit SQLite mappings for User and exact issuer/subject identity persistence. */
export class SqliteUserIdentityRepository implements UserIdentityRepositoryPort {
    constructor(private readonly connection: Database.Database) {}

    findUserStatus(userId: string): UserStatus | undefined {
        const row = this.connection.prepare('SELECT status FROM users WHERE user_id = ?').get(userId) as
            | UserStatusRow
            | undefined;

        return row?.status;
    }

    findUserSecurityEpoch(userId: string): UserSecurityEpoch | undefined {
        const row = this.connection
            .prepare('SELECT security_epoch FROM users WHERE user_id = ?')
            .get(userId) as UserSecurityEpochRow | undefined;

        return row?.security_epoch;
    }

    advanceUserSecurityEpoch(
        userId: string,
        expectedEpoch: UserSecurityEpoch,
        updatedAtMs: number
    ): UserSecurityEpoch | undefined {
        if (
            userId.length === 0 ||
            !Number.isSafeInteger(expectedEpoch) ||
            expectedEpoch < 0 ||
            expectedEpoch >= Number.MAX_SAFE_INTEGER ||
            !Number.isSafeInteger(updatedAtMs) ||
            updatedAtMs < 0
        ) {
            throw new TypeError('User security epoch transition is invalid.');
        }

        const row = this.connection
            .prepare(`
                UPDATE users
                SET security_epoch = security_epoch + 1,
                    updated_at_ms = max(updated_at_ms, ?)
                WHERE user_id = ?
                    AND status = 'active'
                    AND security_epoch = ?
                RETURNING security_epoch
            `)
            .get(updatedAtMs, userId, expectedEpoch) as UserSecurityEpochRow | undefined;

        return row?.security_epoch;
    }

    changeUserStatus(
        query: Readonly<{ userId: string; from: 'active' | 'suspended'; to: 'active' | 'suspended'; updatedAtMs: number }>
    ): boolean {
        validateTimestamp(query.updatedAtMs);

        if (
            query.userId.length === 0 ||
            (query.from !== 'active' && query.from !== 'suspended') ||
            (query.to !== 'active' && query.to !== 'suspended') ||
            query.from === query.to
        ) {
            throw new TypeError('User status transition is invalid.');
        }

        return (
            this.connection
                .prepare('UPDATE users SET status = ?, updated_at_ms = max(updated_at_ms, ?) WHERE user_id = ? AND status = ?')
                .run(query.to, query.updatedAtMs, query.userId, query.from).changes === 1
        );
    }

    findUserIdByExternalIdentity(issuer: string, subject: string): string | undefined {
        const row = this.connection
            .prepare('SELECT user_id FROM external_identities WHERE issuer = ? AND subject = ?')
            .get(issuer, subject) as ExternalIdentityRow | undefined;

        return row?.user_id;
    }

    listActiveExternalIdentities(
        query: Readonly<{ issuer: string; afterUserId?: string; limit: number }>
    ): readonly ActiveExternalIdentity[] {
        if (query.issuer.length === 0 || !Number.isSafeInteger(query.limit) || query.limit < 1 || query.limit > 500) {
            throw new TypeError('Active external identity listing query is invalid.');
        }

        const rows = this.connection
            .prepare(`
                SELECT external_identities.user_id, external_identities.subject, users.security_epoch
                FROM external_identities
                INNER JOIN users ON users.user_id = external_identities.user_id
                WHERE external_identities.issuer = ?
                    AND users.status = 'active'
                    AND external_identities.user_id > ?
                ORDER BY external_identities.user_id
                LIMIT ?
            `)
            .all(query.issuer, query.afterUserId ?? '', query.limit) as ActiveExternalIdentityRow[];

        return Object.freeze(
            rows.map(row =>
                Object.freeze({ userId: row.user_id, subject: row.subject, securityEpoch: row.security_epoch })
            )
        );
    }

    createUser(userId: string, status: UserStatus, createdAtMs: number): void {
        validateTimestamp(createdAtMs);
        this.connection
            .prepare(
                'INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?)'
            )
            .run(userId, status, createdAtMs, createdAtMs);
    }

    bindExternalIdentity(identity: ExternalIdentityReference, createdAtMs: number): void {
        validateTimestamp(createdAtMs);

        if (identity.issuer.length === 0 || identity.subject.length === 0 || identity.userId.length === 0) {
            throw new TypeError('External identity reference is invalid.');
        }

        this.connection
            .prepare(
                'INSERT INTO external_identities (issuer, subject, user_id, created_at_ms) VALUES (?, ?, ?, ?)'
            )
            .run(identity.issuer, identity.subject, identity.userId, createdAtMs);
    }
}

const validateTimestamp = (timestamp: number): void => {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
        throw new TypeError('Identity timestamp is invalid.');
    }
};
