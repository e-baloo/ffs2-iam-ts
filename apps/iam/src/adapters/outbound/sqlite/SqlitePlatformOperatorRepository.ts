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
    PlatformOperatorBootstrapCompletion,
    PlatformOperatorBindingStatus,
    PlatformOperatorRepositoryPort,
    InitialPlatformOperatorBootstrapOutcome,
} from '../../../application/ports/PlatformOperatorRepositoryPort';

type BootstrapStateRow = {
    readonly initial_operator_user_id: string;
    readonly completed_at_ms: number;
};

type OperatorBindingRow = {
    readonly status: PlatformOperatorBindingStatus;
};

/** SQLite implementation for irreversible bootstrap completion and operator bindings. */
export class SqlitePlatformOperatorRepository implements PlatformOperatorRepositoryPort {
    constructor(private readonly connection: Database.Database) {}

    findBootstrapCompletion(): PlatformOperatorBootstrapCompletion | undefined {
        const row = this.connection
            .prepare('SELECT initial_operator_user_id, completed_at_ms FROM iam_bootstrap_state WHERE singleton_id = 1')
            .get() as BootstrapStateRow | undefined;

        return row === undefined
            ? undefined
            : Object.freeze({ initialOperatorUserId: row.initial_operator_user_id, completedAtMs: row.completed_at_ms });
    }

    findPlatformOperatorStatus(userId: string): PlatformOperatorBindingStatus | undefined {
        const row = this.connection
            .prepare('SELECT status FROM platform_operator_bindings WHERE user_id = ?')
            .get(userId) as OperatorBindingRow | undefined;

        return row?.status;
    }

    countActivePlatformOperators(query: Readonly<{ excludingUserId: string }>): number {
        if (typeof query?.excludingUserId !== 'string') {
            throw new TypeError('Active platform operator query is invalid.');
        }

        return (
            this.connection
                .prepare(
                    `SELECT count(*) AS count
                       FROM platform_operator_bindings b
                       JOIN users u ON u.user_id = b.user_id AND u.status = 'active'
                      WHERE b.status = 'active' AND b.user_id <> ?`
                )
                .get(query.excludingUserId) as { count: number }
        ).count;
    }

    createInitialPlatformOperatorBinding(userId: string, createdAtMs: number): InitialPlatformOperatorBootstrapOutcome {
        validateBindingInput(userId, createdAtMs);

        if (this.findBootstrapCompletion() !== undefined) {
            return Object.freeze({ status: 'bootstrap-already-completed' });
        }

        if (this.connection.prepare('SELECT 1 AS found FROM users WHERE user_id = ?').get(userId) === undefined) {
            return Object.freeze({ status: 'operator-not-found' });
        }

        if (this.findPlatformOperatorStatus(userId) !== undefined) {
            return Object.freeze({ status: 'assignment-already-exists' });
        }

        if (
            this.connection
                .prepare('SELECT 1 AS found FROM platform_operator_bindings LIMIT 1')
                .get() !== undefined
        ) {
            return Object.freeze({ status: 'bootstrap-already-completed' });
        }

        this.connection
            .prepare(
                "INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms) VALUES (?, 'active', ?, NULL)"
            )
            .run(userId, createdAtMs);
        this.connection
            .prepare(
                'INSERT INTO iam_bootstrap_state (singleton_id, initial_operator_user_id, completed_at_ms) VALUES (1, ?, ?)'
            )
            .run(userId, createdAtMs);

        return Object.freeze({ status: 'created' });
    }
}

const validateBindingInput = (userId: string, createdAtMs: number): void => {
    if (userId.length === 0 || !Number.isSafeInteger(createdAtMs) || createdAtMs < 0) {
        throw new TypeError('Platform operator bootstrap input is invalid.');
    }
};
