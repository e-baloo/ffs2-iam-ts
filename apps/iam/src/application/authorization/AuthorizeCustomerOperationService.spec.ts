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
import { describe, expect, it } from 'vitest';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from '../../adapters/outbound/sqlite/SqliteMigrations';
import { SqliteMigrationRunner } from '../../adapters/outbound/sqlite/SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import type { AuthorizationScope } from '../../domain/authorization/AuthorizationScope';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseCustomerId, parseTenantId } from '../../domain/identifiers';
import { createTenantKey } from '../../domain/organization';
import { parseUuidV7 } from '../../types/UuidV7';
import type { CustomerAccessTokenClaims } from '../ports/CustomerAccessTokenPort';
import {
    AuthorizeCustomerOperationService,
    MAX_PERMISSION_ALTERNATIVES,
    type AuthorizeAnyCustomerOperationCommand,
    type AuthorizeCustomerOperationCommand,
} from './AuthorizeCustomerOperationService';

const USER = 'user-1';
const OPERATOR = 'operator-1';
const ALPHA = parseCustomerId('1000000001');
const BETA = parseCustomerId('1000000002');
const SESSION_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ad');
const CUSTOMER_SCOPE: AuthorizationScope = { kind: 'customer', customerId: ALPHA };
const PARIS_SCOPE: AuthorizationScope = { kind: 'tenant', tenantKey: createTenantKey(ALPHA, parseTenantId('paris')) };
const NOW_SECONDS = 1_000;
const FRESH_PROOF_MS = 900_000; // 100 s old at NOW
const STALE_PROOF_MS = 600_000; // 400 s old at NOW
const SHA = 'a'.repeat(64);

const CLAIMS: CustomerAccessTokenClaims = Object.freeze({
    userId: USER,
    sessionId: SESSION_ID,
    customerId: ALPHA,
    userSecurityEpoch: 0,
    issuedAtSeconds: parseUnixTimestampSeconds(990),
    notBeforeSeconds: parseUnixTimestampSeconds(990),
    expiresAtSeconds: parseUnixTimestampSeconds(1_100),
});

const command = (overrides: Partial<AuthorizeCustomerOperationCommand> = {}): AuthorizeCustomerOperationCommand => ({
    accessToken: 'valid',
    permissionId: 'crm:orders.read',
    target: { kind: 'customer' },
    requireRecentProof: false,
    ...overrides,
});

describe('AuthorizeCustomerOperationService', () => {
    it('allows a customer-scope grant without writing anything: the session is left untouched', async () => {
        await withFixture(async fixture => {
            fixture.grant('r-1', CUSTOMER_SCOPE, ['crm:orders.read'], []);
            const before = fixture.session();

            await expect(fixture.service.execute(command())).resolves.toEqual({
                status: 'allowed',
                principal: { userId: USER, sessionId: SESSION_ID, customerId: ALPHA },
            });
            expect(fixture.session()).toEqual(before);
        });
    });

    it('allows a tenant-scope grant only for a member tenant inside the session customer', async () => {
        await withFixture(async fixture => {
            fixture.grant('r-t', PARIS_SCOPE, ['crm:orders.read'], []);

            await expect(fixture.service.execute(command({ target: { kind: 'tenant', tenantId: 'paris' } }))).resolves.toMatchObject({
                status: 'allowed',
            });
            // A customer-level grant never covers a tenant, and a tenant grant never covers the customer.
            await expect(fixture.service.execute(command())).resolves.toEqual({ status: 'denied', reason: 'no-role-assignment' });
        });
    });

    it('denies by default with stable reasons and leaves the session untouched', async () => {
        await withFixture(async fixture => {
            const before = fixture.session();

            await expect(fixture.service.execute(command())).resolves.toEqual({ status: 'denied', reason: 'no-role-assignment' });

            fixture.grant('r-1', CUSTOMER_SCOPE, ['crm:orders.write'], []);
            await expect(fixture.service.execute(command())).resolves.toEqual({ status: 'denied', reason: 'permission-not-in-role' });

            fixture.deny('r-3', CUSTOMER_SCOPE, 'crm:orders.read');
            await expect(fixture.service.execute(command())).resolves.toEqual({ status: 'denied', reason: 'explicit-deny' });
            expect(fixture.session()).toEqual(before);
        });
    });

    describe('alternatives (OR group)', () => {
        const any = (permissionIds: string[], overrides: Partial<AuthorizeAnyCustomerOperationCommand> = {}): AuthorizeAnyCustomerOperationCommand => ({
            accessToken: 'valid',
            permissionIds,
            target: { kind: 'customer' },
            requireRecentProof: false,
            ...overrides,
        });

        it('allows on the first listed alternative that passes and leaves the session untouched', async () => {
            await withFixture(async fixture => {
                fixture.grant('r-1', CUSTOMER_SCOPE, ['crm:orders.read', 'crm:orders.write'], []);
                const before = fixture.session();

                await expect(fixture.service.executeAny(any(['crm:orders.admin', 'crm:orders.write', 'crm:orders.read']))).resolves.toEqual({
                    status: 'allowed',
                    matchedPermissionId: 'crm:orders.write',
                    principal: { userId: USER, sessionId: SESSION_ID, customerId: ALPHA },
                });
                expect(fixture.session()).toEqual(before);
            });
        });

        it('is never an AND and never an implication: one explicit Deny still refuses only its own alternative', async () => {
            await withFixture(async fixture => {
                fixture.grant('r-1', CUSTOMER_SCOPE, ['crm:orders.read', 'crm:orders.write'], []);
                fixture.deny('r-2', CUSTOMER_SCOPE, 'crm:orders.read');

                await expect(fixture.service.executeAny(any(['crm:orders.read', 'crm:orders.write']))).resolves.toMatchObject({
                    status: 'allowed',
                    matchedPermissionId: 'crm:orders.write',
                });
                await expect(fixture.service.executeAny(any(['crm:orders.read']))).resolves.toEqual({
                    status: 'denied',
                    reason: 'explicit-deny',
                });
            });
        });

        it('denies when none passes with the first reason and leaves the session untouched', async () => {
            await withFixture(async fixture => {
                fixture.grant('r-1', CUSTOMER_SCOPE, ['crm:orders.write'], []);
                const before = fixture.session();

                await expect(fixture.service.executeAny(any(['ghost:things.read', 'crm:orders.admin']))).resolves.toEqual({
                    status: 'denied',
                    reason: 'permission-unknown',
                });
                expect(fixture.session()).toEqual(before);
            });
        });

        it('asks for fresh proof when an alternative would pass but for the proof', async () => {
            await withFixture(async fixture => {
                fixture.grant('r-1', CUSTOMER_SCOPE, ['crm:orders.read'], []);
                fixture.setProofAuthenticatedAt(STALE_PROOF_MS);

                await expect(
                    fixture.service.executeAny(any(['crm:orders.write', 'crm:orders.read'], { requireRecentProof: true }))
                ).resolves.toEqual({ status: 'denied', reason: 'recent-proof-required' });
            });
        });

        it('rejects an empty, oversized, duplicated or malformed group only after authenticating', async () => {
            await withFixture(async fixture => {
                fixture.grant('r-1', CUSTOMER_SCOPE, ['crm:orders.read'], []);
                const before = fixture.session();
                const tooMany = Array.from({ length: MAX_PERMISSION_ALTERNATIVES + 1 }, (_, index) => `crm:orders.p${index}`);

                for (const group of [[], tooMany, ['crm:orders.read', 'crm:orders.read'], ['crm:orders.read', '*']]) {
                    await expect(fixture.service.executeAny(any(group)), JSON.stringify(group).slice(0, 40)).resolves.toEqual({
                        status: 'denied',
                        reason: 'invalid-request',
                    });
                    await expect(fixture.service.executeAny(any(group, { accessToken: 'invalid' }))).resolves.toEqual({
                        status: 'unauthenticated',
                    });
                }

                expect(fixture.session()).toEqual(before);
            });
        });
    });

    it('requires the permission to be in an imported catalog and still approved for the customer', async () => {
        await withFixture(async fixture => {
            fixture.grant('r-1', CUSTOMER_SCOPE, ['crm:orders.read', 'crm:orders.admin', 'ghost:things.read', 'bc-iam:users.read'], []);

            await expect(fixture.service.execute(command({ permissionId: 'ghost:things.read' }))).resolves.toEqual({
                status: 'denied',
                reason: 'permission-unknown',
            });
            // Imported but not in the catalog entry set.
            await expect(fixture.service.execute(command({ permissionId: 'crm:orders.purge' }))).resolves.toEqual({
                status: 'denied',
                reason: 'permission-unknown',
            });
            // An identifier in IAM's reserved namespace that is not a built-in administrative permission stays unknown.
            await expect(fixture.service.execute(command({ permissionId: 'bc-iam:users.read' }))).resolves.toEqual({
                status: 'denied',
                reason: 'permission-unknown',
            });
            // In the catalog (crm:orders.admin) but outside the customer's approved subset.
            await expect(fixture.service.execute(command({ permissionId: 'crm:orders.admin' }))).resolves.toEqual({
                status: 'denied',
                reason: 'permission-not-approved',
            });
            // Revoking the approval removes access that a role still nominally grants.
            fixture.approve(['crm:orders.write']);
            await expect(fixture.service.execute(command())).resolves.toEqual({ status: 'denied', reason: 'permission-not-approved' });
        });
    });

    it('rejects malformed requests as invalid without touching the session', async () => {
        await withFixture(async fixture => {
            const before = fixture.session();
            const invalid = { status: 'denied', reason: 'invalid-request' };

            await expect(fixture.service.execute(command({ permissionId: 'crm:*' }))).resolves.toEqual(invalid);
            await expect(fixture.service.execute(command({ permissionId: '' }))).resolves.toEqual(invalid);
            await expect(fixture.service.execute(command({ target: { kind: 'tenant', tenantId: 'Not A Slug' } }))).resolves.toEqual(invalid);
            await expect(
                fixture.service.execute(command({ target: { kind: 'platform' } as unknown as AuthorizeCustomerOperationCommand['target'] }))
            ).resolves.toEqual(invalid);
            await expect(
                fixture.service.execute(command({ requireRecentProof: 'yes' as unknown as boolean }))
            ).resolves.toEqual(invalid);
            expect(fixture.session()).toEqual(before);
        });
    });

    it('denies tenants that are unknown, foreign, not joined or blocked', async () => {
        await withFixture(async fixture => {
            fixture.grant('r-t', PARIS_SCOPE, ['crm:orders.read'], []);
            const unavailable = { status: 'denied', reason: 'membership-unavailable' };
            const decide = (tenantId: string) =>
                fixture.service.execute(command({ target: { kind: 'tenant', tenantId } }));

            await expect(decide('lyon')).resolves.toEqual(unavailable); // exists but no membership
            await expect(decide('nowhere')).resolves.toEqual(unavailable); // unknown
            await expect(decide('marseille')).resolves.toEqual(unavailable); // only exists under Beta

            fixture.sql("UPDATE tenant_refs SET status = 'suspended' WHERE customer_id = '1000000001' AND tenant_id = 'paris'");
            await expect(decide('paris')).resolves.toEqual(unavailable);
        });
    });

    it('applies strict recent-proof freshness only when the operation requires it, after RBAC', async () => {
        await withFixture(async fixture => {
            fixture.grant('r-1', CUSTOMER_SCOPE, ['crm:orders.read'], []);

            await expect(fixture.service.execute(command({ requireRecentProof: true }))).resolves.toMatchObject({ status: 'allowed' });

            fixture.setProofAuthenticatedAt(STALE_PROOF_MS);
            await expect(fixture.service.execute(command({ requireRecentProof: false }))).resolves.toMatchObject({ status: 'allowed' });
            await expect(fixture.service.execute(command({ requireRecentProof: true }))).resolves.toEqual({
                status: 'denied',
                reason: 'recent-proof-required',
            });
            // Lacking the permission, the RBAC reason wins, so reauthentication is not requested for nothing.
            await expect(
                fixture.service.execute(command({ requireRecentProof: true, permissionId: 'crm:orders.write' }))
            ).resolves.toEqual({ status: 'denied', reason: 'permission-not-in-role' });
        });
    });

    it('writes nothing for any outcome: no session activity and no audit event, for allow or deny', async () => {
        await withFixture(async fixture => {
            const clock = () => {
                const { version, lastActivityAtMs, idleExpiresAtMs, revokedAtMs } = fixture.session();

                return { version, lastActivityAtMs, idleExpiresAtMs, revokedAtMs };
            };
            const before = clock();
            const auditRows = () => [fixture.countRows('audit_events'), fixture.countRows('outbox_events')];

            await fixture.service.execute(command());
            fixture.grant('r-1', CUSTOMER_SCOPE, ['crm:orders.read', 'crm:orders.write'], []);
            const grantedAudit = auditRows();

            await expect(fixture.service.execute(command())).resolves.toMatchObject({ status: 'allowed' });
            await fixture.service.execute(command({ permissionId: 'ghost:things.read' }));
            await fixture.service.execute(command({ permissionId: 'crm:orders.admin' }));
            await fixture.service.execute(command({ permissionId: '*' }));
            await fixture.service.execute(command({ target: { kind: 'tenant', tenantId: 'Not A Slug' } }));
            fixture.setProofAuthenticatedAt(STALE_PROOF_MS);
            await fixture.service.execute(command({ requireRecentProof: true }));
            await fixture.service.execute(command({ accessToken: 'invalid' }));

            expect(clock()).toEqual(before);
            expect(auditRows()).toEqual(grantedAudit);
        });
    });

    it('is unauthenticated for invalid tokens and for revoked, stale-epoch or blocked sessions', async () => {
        await withFixture(async fixture => {
            fixture.grant('r-1', CUSTOMER_SCOPE, ['crm:orders.read'], []);
            const unauthenticated = { status: 'unauthenticated' };

            await expect(fixture.service.execute(command({ accessToken: 'forged' }))).resolves.toEqual(unauthenticated);
            await expect(fixture.service.execute(command({ accessToken: '' }))).resolves.toEqual(unauthenticated);

            fixture.sql('UPDATE users SET security_epoch = 1');
            await expect(fixture.service.execute(command())).resolves.toEqual(unauthenticated);
            fixture.sql('UPDATE users SET security_epoch = 0');
            await expect(fixture.service.execute(command())).resolves.toMatchObject({ status: 'allowed' });

            fixture.sql("UPDATE customer_memberships SET status = 'suspended'");
            await expect(fixture.service.execute(command())).resolves.toEqual(unauthenticated);
            fixture.sql("UPDATE customer_memberships SET status = 'active'");

            fixture.sql('UPDATE sessions SET revoked_at_ms = 950000');
            await expect(fixture.service.execute(command())).resolves.toEqual(unauthenticated);
        });
    });

    it('decides IAM built-in administrative permissions from the role alone, at customer scope only', async () => {
        await withFixture(async fixture => {
            // No imported catalog and no customer approval exist for `bc-iam`; the role grant is the whole decision.
            const read = command({ permissionId: 'bc-iam:role.read' });

            await expect(fixture.service.execute(read)).resolves.toEqual({ status: 'denied', reason: 'no-role-assignment' });

            fixture.grant('r-admin', CUSTOMER_SCOPE, ['bc-iam:role.read', 'bc-iam:membership.read'], []);
            await expect(fixture.service.execute(read)).resolves.toEqual({
                status: 'allowed',
                principal: { userId: USER, sessionId: SESSION_ID, customerId: ALPHA },
            });
            await expect(fixture.service.execute(command({ permissionId: 'bc-iam:membership.read' }))).resolves.toMatchObject({
                status: 'allowed',
            });
            // Held by no role: the other frozen permission is still refused.
            await expect(fixture.service.execute(command({ permissionId: 'bc-iam:assignment.read' }))).resolves.toEqual({
                status: 'denied',
                reason: 'permission-not-in-role',
            });
            // Never decidable at tenant scope, even if a role named it.
            await expect(
                fixture.service.execute(command({ permissionId: 'bc-iam:role.read', target: { kind: 'tenant', tenantId: 'paris' } }))
            ).resolves.toEqual({ status: 'denied', reason: 'invalid-request' });
            // An unfrozen identifier in the namespace is unknown regardless of grants.
            await expect(fixture.service.execute(command({ permissionId: 'bc-iam:role.write' }))).resolves.toEqual({
                status: 'denied',
                reason: 'permission-unknown',
            });

            fixture.deny('r-deny', CUSTOMER_SCOPE, 'bc-iam:role.read');
            await expect(fixture.service.execute(read)).resolves.toEqual({ status: 'denied', reason: 'explicit-deny' });
        });
    });

    it('does not let another customer\'s administrator role authorize IAM administration here', async () => {
        await withFixture(async fixture => {
            fixture.sql("INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES ('user-1', '1000000002', 'active', 1, 1)");
            fixture.grant('r-beta-admin', { kind: 'customer', customerId: BETA }, ['bc-iam:role.read'], []);

            await expect(fixture.service.execute(command({ permissionId: 'bc-iam:role.read' }))).resolves.toEqual({
                status: 'denied',
                reason: 'no-role-assignment',
            });
        });
    });

    it('does not let a role assigned in another scope authorize the current one', async () => {
        await withFixture(async fixture => {
            fixture.sql("INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES ('user-1', '1000000002', 'active', 1, 1)");
            fixture.grant('r-beta', { kind: 'customer', customerId: BETA }, ['crm:orders.read'], []);

            await expect(fixture.service.execute(command())).resolves.toEqual({ status: 'denied', reason: 'no-role-assignment' });
        });
    });
});

type Fixture = Awaited<ReturnType<typeof createFixture>>;

const withFixture = async (run: (fixture: Fixture) => Promise<void>): Promise<void> => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-authorize-operation-'));
    const fixture = await createFixture(join(directory, 'iam.sqlite'));

    try {
        await run(fixture);
    } finally {
        fixture.close();
        rmSync(directory, { recursive: true, force: true });
    }
};

const createFixture = async (filename: string) => {
    const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);
    const db = bootstrap.connectionForInfrastructure;

    new SqliteMigrationRunner(db, IAM_SQLITE_MIGRATIONS).migrate();

    for (const id of [USER, OPERATOR]) {
        db.prepare("INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, 'active', 1, 1)").run(id);
    }

    const customer = db.prepare("INSERT INTO customer_refs VALUES (?, ?, 'active', 1, 1)");
    customer.run('1000000001', 'Alpha');
    customer.run('1000000002', 'Beta');

    const tenant = db.prepare("INSERT INTO tenant_refs VALUES (?, ?, ?, 'active', 1, 1)");
    tenant.run('1000000001', 'paris', 'Paris');
    tenant.run('1000000001', 'lyon', 'Lyon');
    tenant.run('1000000002', 'marseille', 'Marseille');

    db.prepare("INSERT INTO platform_operator_bindings VALUES ('operator-1', 'active', 1, NULL)").run();
    db.prepare("INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES ('user-1', '1000000001', 'active', 1, 1)").run();
    db.prepare("INSERT INTO tenant_memberships VALUES ('user-1', '1000000001', 'paris', 1)").run();
    bootstrap.close();

    const runtime = new SqliteApplicationRuntime(filename);
    const raw = new SqliteUnitOfWorkAdapter(filename, () => undefined);
    const sql = (statement: string) => void raw.connectionForInfrastructure.exec(statement);
    const countRows = (table: string) =>
        (raw.connectionForInfrastructure.prepare(`SELECT count(*) AS count FROM ${table}`).get() as { count: number }).count;

    runtime.runInTransaction(transaction => {
        transaction.permissionCatalogs.applyCatalogImport({
            catalogNamespace: 'crm',
            resourceIdentifier: 'urn:ffs2:crm',
            revision: { catalogVersion: 1, manifestSha256: SHA },
            permissionIds: ['crm:orders.admin', 'crm:orders.read', 'crm:orders.write'],
            importedAtMs: 1,
            importedByOperatorUserId: OPERATOR,
        });
        transaction.permissionCatalogs.replaceCustomerApproval({
            customerId: ALPHA,
            catalogNamespace: 'crm',
            permissionIds: ['crm:orders.read', 'crm:orders.write'],
            approvedAtMs: 1,
            approvedByOperatorUserId: OPERATOR,
        });
        expect(
            transaction.sessions.createCustomerSession({
                sessionId: SESSION_ID,
                userId: USER,
                customerId: ALPHA,
                createdAtMs: 900_000,
                idleTimeoutMs: 600_000,
                absoluteExpiresAtMs: 5_000_000,
                authenticationConnectionId: 'human-connection-v1',
                authenticationEvidence: {
                    proof: { version: 1, method: 'webauthn', uv: true, authenticated_at_ms: FRESH_PROOF_MS },
                    timestampPrecisionMs: 1_000,
                },
            })
        ).toBe(true);
    });

    const service = new AuthorizeCustomerOperationService(
        {
            verifyCustomerAccessToken: async (token: string) => (token === 'valid' ? CLAIMS : undefined),
        } as never,
        runtime,
        { now: () => parseUnixTimestampSeconds(NOW_SECONDS) },
        1_000
    );

    return {
        service,
        sql,
        countRows,
        session: () => {
            const session = runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession(SESSION_ID));

            if (session === undefined) {
                throw new Error('Fixture session is missing.');
            }

            return session;
        },
        grant: (roleId: string, scope: AuthorizationScope, allowed: string[], denied: string[]) =>
            runtime.runInTransaction(transaction => {
                transaction.roles.createRole({ roleId, name: roleId, scope, permissionIds: allowed, deniedPermissionIds: denied, createdAtMs: 1 });
                transaction.roles.assignRoleToUser({ userId: USER, roleId, scope, createdAtMs: 1 });
            }),
        deny: (roleId: string, scope: AuthorizationScope, permissionId: string) =>
            runtime.runInTransaction(transaction => {
                transaction.roles.createRole({ roleId, name: roleId, scope, permissionIds: [], deniedPermissionIds: [permissionId], createdAtMs: 1 });
                transaction.roles.assignRoleToUser({ userId: USER, roleId, scope, createdAtMs: 1 });
            }),
        approve: (permissionIds: string[]) =>
            runtime.runInTransaction(transaction =>
                transaction.permissionCatalogs.replaceCustomerApproval({
                    customerId: ALPHA,
                    catalogNamespace: 'crm',
                    permissionIds,
                    approvedAtMs: 2,
                    approvedByOperatorUserId: OPERATOR,
                })
            ),
        setProofAuthenticatedAt: (authenticatedAtMs: number) =>
            sql(
                `UPDATE session_authentication_evidence SET authenticated_at_ms = ${authenticatedAtMs}`
            ),
        close: () => {
            raw.close();
            runtime.onApplicationShutdown();
        },
    };
};
