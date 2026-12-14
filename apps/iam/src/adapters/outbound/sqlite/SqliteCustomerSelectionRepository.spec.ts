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

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type Database from 'better-sqlite3';
import { describe, expect, it } from 'vitest';
import { SqliteApplicationRuntime } from './SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from './SqliteMigrations';
import { SqliteMigrationRunner } from './SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from './SqliteUnitOfWorkAdapter';
import { parseSelectionCredentialDigest } from '../../../types/SelectionCredentialDigest';
import { parseUuidV7 } from '../../../types/UuidV7';

const ISSUER = 'https://idp.example.test/realms/customer';
const CONNECTION_ID = 'keycloak-alpha';

describe('SQLite customer login eligibility repository', () => {
    it('stores credential digests and reads the verified, epoch-bound pending selection context', () => {
        withSeededRuntime((runtime, connection) => {
            const input = selectionContextInput();
            expect(runtime.runInTransaction(transaction => transaction.customerSelection.createPendingContext(input))).toBe(
                true
            );

            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.findPendingContext(selectionContextLookup(input))
                )
            ).toEqual({
                contextId: input.contextId,
                userId: input.userId,
                issuer: input.issuer,
                subject: input.subject,
                connectionId: input.connectionId,
                userSecurityEpoch: input.userSecurityEpoch,
                authenticationEvidence: input.authenticationEvidence,
                createdAtMs: input.createdAtMs,
                expiresAtMs: input.expiresAtMs,
            });

            const persisted = connection
                .prepare('SELECT * FROM customer_selection_contexts')
                .get() as Record<string, unknown>;
            expect(persisted.ticket_digest).toBe(input.ticketDigest);
            expect(persisted.browser_binding_digest).toBe(input.browserBindingDigest);
            expect(persisted.context_id).toBe(input.contextId);
            expect(Object.keys(persisted)).not.toContain('ticket');
            expect(Object.keys(persisted)).not.toContain('browser_binding_token');

            const insertWithoutContextId = connection.prepare(`
                INSERT INTO customer_selection_contexts (
                    ticket_digest,
                    browser_binding_digest,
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
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL)
            `);
            expect(() =>
                insertWithoutContextId.run(
                    'c'.repeat(64),
                    'd'.repeat(64),
                    input.userId,
                    input.issuer,
                    input.subject,
                    input.connectionId,
                    input.userSecurityEpoch,
                    1,
                    'webauthn',
                    1,
                    input.authenticationEvidence.proof.authenticated_at_ms,
                    input.authenticationEvidence.timestampPrecisionMs,
                    input.createdAtMs,
                    input.expiresAtMs
                )
            ).toThrow('selection context ID is required');
        });
    });

    it('requires a valid, unique UUIDv7 context ID', () => {
        withSeededRuntime(runtime => {
            const input = selectionContextInput();
            expect(runtime.runInTransaction(transaction => transaction.customerSelection.createPendingContext(input))).toBe(
                true
            );

            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.createPendingContext({
                        ...input,
                        contextId: 'not-a-uuid' as never,
                        ticketDigest: parseSelectionCredentialDigest('c'.repeat(64)),
                        browserBindingDigest: parseSelectionCredentialDigest('d'.repeat(64)),
                    })
                )
            ).toThrow('Customer selection context is invalid.');

            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.createPendingContext({
                        ...input,
                        ticketDigest: parseSelectionCredentialDigest('c'.repeat(64)),
                        browserBindingDigest: parseSelectionCredentialDigest('d'.repeat(64)),
                    })
                )
            ).toThrow();

            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.createPendingContext({
                        ...input,
                        contextId: parseUuidV7(input.contextId.toUpperCase()),
                        ticketDigest: parseSelectionCredentialDigest('e'.repeat(64)),
                        browserBindingDigest: parseSelectionCredentialDigest('f'.repeat(64)),
                    })
                )
            ).toThrow();
        });
    });

    it('fails closed for contexts created before the UUIDv7 context-ID migration', () => {
        withLegacyPendingContext((runtime, connection) => {
            expect(
                connection.prepare('SELECT context_id FROM customer_selection_contexts').get()
            ).toEqual({ context_id: null });

            const lookup = {
                ticketDigest: parseSelectionCredentialDigest('a'.repeat(64)),
                browserBindingDigest: parseSelectionCredentialDigest('b'.repeat(64)),
                nowMs: 100_001,
            };

            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.findPendingContext(lookup)
                )
            ).toBeUndefined();
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.finishPendingContext({ ...lookup, outcome: 'confirmed' })
                )
            ).toBeUndefined();
        });
    });

    it('requires the current User, exact identity mapping and matching security epoch at context creation', () => {
        withSeededRuntime((runtime, connection) => {
            const input = selectionContextInput();

            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.createPendingContext({ ...input, subject: 'other-subject' })
                )
            ).toBe(false);
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.createPendingContext({ ...input, userSecurityEpoch: 1 })
                )
            ).toBe(false);

            connection.prepare("UPDATE users SET status = 'suspended' WHERE user_id = 'user-1'").run();
            expect(runtime.runInTransaction(transaction => transaction.customerSelection.createPendingContext(input))).toBe(
                false
            );
        });
    });

    it('binds context reads and terminal consumption to the browser and strict expiry boundary', () => {
        withSeededRuntime((runtime, connection) => {
            const input = selectionContextInput();
            const lookup = selectionContextLookup(input);
            runtime.runInTransaction(transaction => transaction.customerSelection.createPendingContext(input));

            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.findPendingContext({
                        ...lookup,
                        browserBindingDigest: parseSelectionCredentialDigest('c'.repeat(64)),
                    })
                )
            ).toBeUndefined();
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.findPendingContext({ ...lookup, nowMs: input.expiresAtMs })
                )
            ).toBeUndefined();
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.finishPendingContext({
                        ...lookup,
                        nowMs: input.expiresAtMs,
                        outcome: 'confirmed',
                    })
                )
            ).toBeUndefined();
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.finishPendingContext({ ...lookup, outcome: 'confirmed' })
                )
            ).toBeDefined();
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.finishPendingContext({ ...lookup, outcome: 'confirmed' })
                )
            ).toBeUndefined();
            expect(() =>
                connection
                    .prepare("UPDATE customer_selection_contexts SET status = 'pending', consumed_at_ms = NULL")
                    .run()
            ).toThrow();
        });
    });

    it('supports cancellation as a terminal one-use outcome', () => {
        withSeededRuntime(runtime => {
            const input = selectionContextInput();
            const lookup = selectionContextLookup(input);
            runtime.runInTransaction(transaction => transaction.customerSelection.createPendingContext(input));

            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.finishPendingContext({ ...lookup, outcome: 'cancelled' })
                )
            ).toMatchObject({ userId: input.userId, expiresAtMs: input.expiresAtMs });
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.findPendingContext(lookup)
                )
            ).toBeUndefined();
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.finishPendingContext({ ...lookup, outcome: 'cancelled' })
                )
            ).toBeUndefined();
        });
    });

    it('invalidates a pending context after User security-epoch change', () => {
        withSeededRuntime((runtime, connection) => {
            const input = selectionContextInput();
            runtime.runInTransaction(transaction => transaction.customerSelection.createPendingContext(input));
            connection.prepare("UPDATE users SET security_epoch = 1 WHERE user_id = 'user-1'").run();

            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.findPendingContext(selectionContextLookup(input))
                )
            ).toBeUndefined();
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.finishPendingContext({
                        ...selectionContextLookup(input),
                        outcome: 'confirmed',
                    })
                )
            ).toBeUndefined();
        });
    });

    it('rolls back terminal context consumption with the enclosing transaction', () => {
        withSeededRuntime(runtime => {
            const input = selectionContextInput();
            const lookup = selectionContextLookup(input);
            runtime.runInTransaction(transaction => transaction.customerSelection.createPendingContext(input));

            expect(() =>
                runtime.runInTransaction(transaction => {
                    expect(
                        transaction.customerSelection.finishPendingContext({ ...lookup, outcome: 'confirmed' })
                    ).toBeDefined();
                    throw new Error('simulated session creation failure');
                })
            ).toThrow('simulated session creation failure');

            expect(
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.findPendingContext(lookup)
                )
            ).toBeDefined();
        });
    });

    it('rejects malformed or overlong context input before writing', () => {
        withSeededRuntime(runtime => {
            const input = selectionContextInput();

            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.createPendingContext({
                        ...input,
                        expiresAtMs: input.createdAtMs + 300_001,
                    })
                )
            ).toThrow('Customer selection context is invalid.');
            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.createPendingContext({
                        ...input,
                        expiresAtMs: input.createdAtMs + 999,
                    })
                )
            ).toThrow('Customer selection context is invalid.');
            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.createPendingContext({
                        ...input,
                        authenticationEvidence: {
                            ...input.authenticationEvidence,
                            proof: { ...input.authenticationEvidence.proof, uv: false as never },
                        },
                    })
                )
            ).toThrow('Customer selection context is invalid.');
            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.findPendingContext({
                        ...selectionContextLookup(input),
                        ticketDigest: 'not-a-digest' as never,
                    })
                )
            ).toThrow('Customer selection context lookup is invalid.');
        });
    });

    it('requires active membership, active customer, explicit connection approval and active assurance policy', () => {
        withSeededRuntime((runtime, connection) => {
            insertCustomer(connection, '1000000001', 'Eligible Alpha');
            insertCustomer(connection, '1000000002', 'Other issuer approval');
            insertCustomer(connection, '1000000003', 'Revoked approval');
            insertCustomer(connection, '1000000004', 'No policy');
            insertCustomer(connection, '1000000005', 'Revoked policy');
            insertCustomer(connection, '1000000006', 'Suspended customer', 'suspended');
            insertCustomer(connection, '1000000007', 'Suspended membership');

            for (const customerId of [
                '1000000001',
                '1000000002',
                '1000000003',
                '1000000004',
                '1000000005',
                '1000000006',
                '1000000007',
            ]) {
                insertMembership(connection, customerId, customerId === '1000000007' ? 'suspended' : 'active');
            }

            insertApproval(connection, '1000000001', CONNECTION_ID, 'active');
            insertApproval(connection, '1000000002', CONNECTION_ID, 'active', 'https://other.example.test/oidc');
            insertApproval(connection, '1000000003', CONNECTION_ID, 'revoked');
            insertApproval(connection, '1000000004', CONNECTION_ID, 'active');
            insertApproval(connection, '1000000005', CONNECTION_ID, 'active');
            insertApproval(connection, '1000000006', CONNECTION_ID, 'active');
            insertApproval(connection, '1000000007', CONNECTION_ID, 'active');

            for (const customerId of [
                '1000000001',
                '1000000002',
                '1000000003',
                '1000000005',
                '1000000006',
                '1000000007',
            ]) {
                insertPolicy(connection, customerId, customerId === '1000000005' ? 'revoked' : 'active');
            }

            expect(readEligibleCustomers(runtime)).toEqual({
                items: [{ id: '1000000001', label: 'Eligible Alpha' }],
                pagination: { page: 1, page_size: 25, total_items: 1, total_pages: 1 },
            });
        });
    });

    it('does not infer connection approval or assurance policy from customer and membership rows alone', () => {
        withSeededRuntime((runtime, connection) => {
            insertCustomer(connection, '1000000001', 'Customer Alpha');
            insertCustomer(connection, '1000000002', 'Customer Beta');
            insertMembership(connection, '1000000001', 'active');
            insertMembership(connection, '1000000002', 'active');

            expect(readEligibleCustomers(runtime)).toEqual({
                items: [],
                pagination: { page: 1, page_size: 25, total_items: 0, total_pages: 0 },
            });
        });
    });

    it('counts the complete eligible set before returning a numbered page', () => {
        withSeededRuntime((runtime, connection) => {
            for (let index = 0; index < 21; index += 1) {
                const customerId = String(1_000_000_100 + index);
                insertCustomer(connection, customerId, `Customer ${index + 1}`);
                insertMembership(connection, customerId, 'active');
                insertApproval(connection, customerId, CONNECTION_ID, 'active');
                insertPolicy(connection, customerId, 'active');
            }

            expect(readEligibleCustomers(runtime, { page: 3, pageSize: 10 })).toEqual({
                items: [{ id: '1000000120', label: 'Customer 21' }],
                pagination: { page: 3, page_size: 10, total_items: 21, total_pages: 3 },
            });
        });
    });

    it('filters an inactive User', () => {
        withSeededRuntime((runtime, connection) => {
            insertCustomer(connection, '1000000001', 'Customer Alpha');
            insertMembership(connection, '1000000001', 'active');
            insertApproval(connection, '1000000001', CONNECTION_ID, 'active');
            insertPolicy(connection, '1000000001', 'active');
            connection.prepare("UPDATE users SET status = 'suspended' WHERE user_id = 'user-1'").run();

            expect(readEligibleCustomers(runtime)).toMatchObject({
                items: [],
                pagination: { total_items: 0, total_pages: 0 },
            });
        });
    });

    it('does not fuse the same User through another exact issuer/subject pair or connection', () => {
        withSeededRuntime((runtime, connection) => {
            insertCustomer(connection, '1000000001', 'Customer Alpha');
            insertMembership(connection, '1000000001', 'active');
            insertApproval(connection, '1000000001', CONNECTION_ID, 'active');
            insertPolicy(connection, '1000000001', 'active');

            expect(readEligibleCustomers(runtime, { subject: 'different-opaque-subject' })).toMatchObject({
                items: [],
                pagination: { total_items: 0 },
            });
            expect(readEligibleCustomers(runtime, { connectionId: 'another-connection' })).toMatchObject({
                items: [],
                pagination: { total_items: 0 },
            });
        });
    });

    it('rejects invalid numbered-page bounds', () => {
        withSeededRuntime(runtime => {
            expect(() => readEligibleCustomers(runtime, { page: 1, pageSize: 9 })).toThrow(
                'Eligible-customer query is invalid.'
            );
            expect(() => readEligibleCustomers(runtime, { page: Number.MAX_SAFE_INTEGER, pageSize: 100 })).toThrow(
                'Eligible-customer query is invalid.'
            );
        });
    });
});

const selectionContextInput = () => ({
    contextId: parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ab'),
    ticketDigest: parseSelectionCredentialDigest('a'.repeat(64)),
    browserBindingDigest: parseSelectionCredentialDigest('b'.repeat(64)),
    userId: 'user-1',
    issuer: ISSUER,
    subject: 'opaque-subject-1',
    connectionId: CONNECTION_ID,
    userSecurityEpoch: 0,
    authenticationEvidence: {
        proof: {
            version: 1 as const,
            method: 'webauthn' as const,
            uv: true as const,
            authenticated_at_ms: 10_000,
        },
        timestampPrecisionMs: 1_000,
    },
    createdAtMs: 100_000,
    expiresAtMs: 400_000,
});

const selectionContextLookup = (input: ReturnType<typeof selectionContextInput>) => ({
    ticketDigest: input.ticketDigest,
    browserBindingDigest: input.browserBindingDigest,
    nowMs: input.createdAtMs + 1,
});

const readEligibleCustomers = (
    runtime: SqliteApplicationRuntime,
    request: {
        readonly page?: number;
        readonly pageSize?: number;
        readonly issuer?: string;
        readonly subject?: string;
        readonly connectionId?: string;
    } = {}
) =>
    runtime.runInTransaction(transaction =>
        transaction.customerSelection.listEligibleCustomers({
            userId: 'user-1',
            issuer: request.issuer ?? ISSUER,
            subject: request.subject ?? 'opaque-subject-1',
            connectionId: request.connectionId ?? CONNECTION_ID,
            assuranceProfile: 'webauthn_uv_v1',
            page: request.page ?? 1,
            pageSize: request.pageSize ?? 25,
        })
    );

const insertCustomer = (
    connection: Database.Database,
    customerId: string,
    label: string,
    status: 'active' | 'suspended' = 'active'
): void => {
    connection
        .prepare(
            'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
        )
        .run(customerId, label, status, 1, 1);
};

const insertMembership = (
    connection: Database.Database,
    customerId: string,
    status: 'active' | 'suspended'
): void => {
    connection
        .prepare(
            'INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
        )
        .run('user-1', customerId, status, 1, 1);
};

const insertApproval = (
    connection: Database.Database,
    customerId: string,
    connectionId: string,
    status: 'active' | 'revoked',
    issuer = ISSUER
): void => {
    connection
        .prepare(
            'INSERT INTO customer_oidc_connection_approvals (customer_id, connection_id, issuer, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?)'
        )
        .run(customerId, connectionId, issuer, status, 1, 1);
};

const insertPolicy = (
    connection: Database.Database,
    customerId: string,
    status: 'active' | 'revoked'
): void => {
    connection
        .prepare(
            'INSERT INTO customer_human_authentication_policies (customer_id, required_assurance_profile, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
        )
        .run(customerId, 'webauthn_uv_v1', status, 1, 1);
};

const withSeededRuntime = (
    run: (runtime: SqliteApplicationRuntime, connection: Database.Database) => void
): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-customer-selection-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        const connection = bootstrap.connectionForInfrastructure;
        connection
            .prepare('INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?)')
            .run('user-1', 'active', 1, 1);
        connection
            .prepare('INSERT INTO external_identities (issuer, subject, user_id, created_at_ms) VALUES (?, ?, ?, ?)')
            .run(ISSUER, 'opaque-subject-1', 'user-1', 1);
        const runtime = new SqliteApplicationRuntime(filename);

        try {
            run(runtime, connection);
        } finally {
            runtime.onApplicationShutdown();
        }
    } finally {
        bootstrap.close();
        rmSync(directory, { recursive: true, force: true });
    }
};

const withLegacyPendingContext = (
    run: (runtime: SqliteApplicationRuntime, connection: Database.Database) => void
): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-legacy-selection-context-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        new SqliteMigrationRunner(
            bootstrap.connectionForInfrastructure,
            IAM_SQLITE_MIGRATIONS.filter(migration => migration.version <= 10)
        ).migrate();
        const connection = bootstrap.connectionForInfrastructure;
        connection
            .prepare('INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?)')
            .run('user-1', 'active', 1, 1);
        connection
            .prepare('INSERT INTO external_identities (issuer, subject, user_id, created_at_ms) VALUES (?, ?, ?, ?)')
            .run(ISSUER, 'opaque-subject-1', 'user-1', 1);
        connection
            .prepare(`
                INSERT INTO customer_selection_contexts (
                    ticket_digest,
                    browser_binding_digest,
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
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            `)
            .run(
                'a'.repeat(64),
                'b'.repeat(64),
                'user-1',
                ISSUER,
                'opaque-subject-1',
                CONNECTION_ID,
                0,
                1,
                'webauthn',
                1,
                10_000,
                1_000,
                100_000,
                400_000,
                'pending',
                null
            );

        const runtime = new SqliteApplicationRuntime(filename);

        try {
            run(runtime, connection);
        } finally {
            runtime.onApplicationShutdown();
        }
    } finally {
        bootstrap.close();
        rmSync(directory, { recursive: true, force: true });
    }
};
