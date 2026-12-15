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
import { describe, expect, it, vi } from 'vitest';
import { CatalogCustomerSessionAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogCustomerSessionAuditEventFactoryAdapter';
import { NodeRefreshCredentialAdapter } from '../../adapters/outbound/crypto/NodeRefreshCredentialAdapter';
import { NodeUuidV7Adapter } from '../../adapters/outbound/crypto/NodeUuidV7Adapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseUuidV7 } from '../../types/UuidV7';
import { AuthenticateCustomerAccessTokenService } from '../authentication/AuthenticateCustomerAccessTokenService';
import type { CustomerAccessTokenClaims, CustomerAccessTokenVerifierPort } from '../ports/CustomerAccessTokenPort';
import type { AuditFailureLoggerPort } from '../ports/AuditFailureLoggerPort';
import { LogoutCustomerSessionService } from './LogoutCustomerSessionService';

const USER_ID = 'user-logout-1';
const CUSTOMER_ID = '1000000001';
const SESSION_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ab');
const FAMILY_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ac');
const OTHER_SESSION_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ad');
const OTHER_FAMILY_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ae');
const ACCESS_TOKEN = 'synthetic-logout-access-token';

const claims: CustomerAccessTokenClaims = Object.freeze({
    userId: USER_ID,
    sessionId: SESSION_ID,
    customerId: parseCustomerId(CUSTOMER_ID),
    userSecurityEpoch: 0,
    issuedAtSeconds: parseUnixTimestampSeconds(190),
    notBeforeSeconds: parseUnixTimestampSeconds(190),
    expiresAtSeconds: parseUnixTimestampSeconds(300),
});

const auditContext = Object.freeze({ origin: 'internal' as const, correlationId: 'logout-correlation-1' });

describe('LogoutCustomerSessionService', () => {
    it('authenticates and revokes only the caller session and its refresh family with the success audit', async () => {
        await withRuntime(async (runtime, filename) => {
            const service = createService(runtime);

            expect(await service.execute({ accessToken: ACCESS_TOKEN, auditContext })).toEqual({ status: 'logged-out' });
            expect(runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession(SESSION_ID)?.revokedAtMs)).toBe(
                200_000
            );
            expect(
                runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession(OTHER_SESSION_ID)?.revokedAtMs)
            ).toBeNull();
            expect(runtime.runInTransaction(transaction => transaction.identities.findUserSecurityEpoch(USER_ID))).toBe(0);

            withConnection(filename, connection => {
                expect(
                    connection.prepare('SELECT revoked_at_ms FROM refresh_families WHERE session_id = ?').get(SESSION_ID)
                ).toEqual({ revoked_at_ms: 200_000 });
                expect(
                    connection.prepare('SELECT revoked_at_ms FROM refresh_families WHERE session_id = ?').get(OTHER_SESSION_ID)
                ).toEqual({ revoked_at_ms: null });
                expect(
                    connection.prepare(`
                        SELECT action, reason_code, actor_kind, actor_id, subject_id, customer_id
                        FROM audit_events
                    `).all()
                ).toEqual([
                    {
                        action: 'session.customer.logout',
                        reason_code: 'completed',
                        actor_kind: 'user',
                        actor_id: USER_ID,
                        subject_id: USER_ID,
                        customer_id: CUSTOMER_ID,
                    },
                ]);
                expect(
                    connection.prepare('SELECT count(*) AS count FROM outbox_events').get()
                ).toEqual({ count: 1 });
            });

            await expect(createAuthenticator(runtime).execute({ accessToken: ACCESS_TOKEN })).resolves.toEqual({
                status: 'unauthenticated',
            });
        });
    });

    it('records an unauthenticated attempt without exposing the token or a session identifier', async () => {
        await withRuntime(async (runtime, filename) => {
            expect(await createService(runtime).execute({ accessToken: 'invalid-logout-token', auditContext })).toEqual({
                status: 'denied',
                reasonCode: 'session-not-found',
                auditPersisted: true,
            });

            withConnection(filename, connection => {
                const event = connection.prepare(`
                    SELECT action, reason_code, actor_kind, actor_id, subject_id, customer_id
                    FROM audit_events
                `).get();

                expect(event).toEqual({
                    action: 'session.customer.logout_denied',
                    reason_code: 'session-not-found',
                    actor_kind: null,
                    actor_id: null,
                    subject_id: null,
                    customer_id: null,
                });
                expect(JSON.stringify(event)).not.toContain('invalid-logout-token');
                expect(JSON.stringify(event)).not.toContain(SESSION_ID);
            });
        });
    });

    it('records a session-not-active denial if the session becomes inactive after authentication', async () => {
        await withRuntime(async (runtime, filename) => {
            const authenticator = createAuthenticator(runtime);
            const authenticate = authenticator.execute.bind(authenticator);
            vi.spyOn(authenticator, 'execute').mockImplementation(async input => {
                const result = await authenticate(input);

                if (result.status === 'authenticated') {
                    runtime.runInTransaction(transaction => {
                        transaction.sessions.revokeCustomerSession(SESSION_ID, 200_000);
                    });
                }

                return result;
            });

            expect(await createService(runtime, authenticator).execute({ accessToken: ACCESS_TOKEN, auditContext })).toEqual({
                status: 'denied',
                reasonCode: 'session-not-active',
                auditPersisted: true,
            });
            withConnection(filename, connection => {
                expect(connection.prepare(`
                    SELECT action, reason_code, actor_kind, actor_id, subject_id, customer_id
                    FROM audit_events
                `).get()).toEqual({
                    action: 'session.customer.logout_denied',
                    reason_code: 'session-not-active',
                    actor_kind: 'user',
                    actor_id: USER_ID,
                    subject_id: USER_ID,
                    customer_id: CUSTOMER_ID,
                });
            });
        });
    });

    it('rolls back the logout and refresh-family revocation if success audit persistence fails', async () => {
        await withRuntime(async (runtime, filename) => {
            withConnection(filename, connection => {
                connection.exec(`
                    CREATE TRIGGER reject_customer_logout_audit
                    BEFORE INSERT ON audit_events
                    WHEN NEW.action = 'session.customer.logout'
                    BEGIN
                        SELECT RAISE(FAIL, 'audit store unavailable');
                    END;
                `);
            });

            await expect(createService(runtime).execute({ accessToken: ACCESS_TOKEN, auditContext })).rejects.toThrow(
                'audit store unavailable'
            );
            expect(runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession(SESSION_ID)?.revokedAtMs)).toBe(
                null
            );
            withConnection(filename, connection => {
                expect(
                    connection.prepare('SELECT revoked_at_ms FROM refresh_families WHERE session_id = ?').get(SESSION_ID)
                ).toEqual({ revoked_at_ms: null });
                expect(connection.prepare('SELECT count(*) AS count FROM audit_events').get()).toEqual({ count: 0 });
            });
        }, { log: vi.fn() });
    });
});

const createService = (
    runtime: SqliteApplicationRuntime,
    authenticator = createAuthenticator(runtime)
) =>
    new LogoutCustomerSessionService(
        runtime,
        authenticator,
        { now: () => parseUnixTimestampSeconds(200) },
        new CatalogCustomerSessionAuditEventFactoryAdapter(new NodeUuidV7Adapter())
    );

const createAuthenticator = (runtime: SqliteApplicationRuntime) => {
    const verifier: CustomerAccessTokenVerifierPort = {
        verifyCustomerAccessToken: async token => (token === ACCESS_TOKEN ? claims : undefined),
    };

    return new AuthenticateCustomerAccessTokenService(verifier, runtime, {
        now: () => parseUnixTimestampSeconds(200),
    });
};

const withRuntime = async (
    run: (runtime: SqliteApplicationRuntime, filename: string) => Promise<void>,
    auditFailureLogger: AuditFailureLoggerPort = { log: () => undefined }
): Promise<void> => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-logout-customer-session-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename, undefined, auditFailureLogger);

    try {
        withConnection(filename, connection => {
            connection.exec(`
                INSERT INTO users (user_id, status, created_at_ms, updated_at_ms)
                VALUES ('${USER_ID}', 'active', 1, 1);
                INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
                VALUES ('${CUSTOMER_ID}', 'Logout Customer', 'active', 1, 1);
                INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms)
                VALUES ('${USER_ID}', '${CUSTOMER_ID}', 'active', 1, 1);
            `);
        });

        const credentials = new NodeRefreshCredentialAdapter();
        runtime.runInTransaction(transaction => {
            const session = transaction.sessions.createCustomerSession({
                sessionId: SESSION_ID,
                userId: USER_ID,
                customerId: CUSTOMER_ID,
                createdAtMs: 190_000,
                idleTimeoutMs: 900_000,
                absoluteExpiresAtMs: 1_000_000,
                authenticationConnectionId: 'human-connection-v1',
                authenticationEvidence: {
                    proof: {
                        version: 1,
                        method: 'webauthn',
                        uv: true,
                        authenticated_at_ms: 190_000,
                    },
                    timestampPrecisionMs: 1_000,
                },
            });

            const sessionFamily = transaction.sessions.createCustomerRefreshFamily({
                familyId: FAMILY_ID,
                sessionId: SESSION_ID,
                initialCredentialDigest: credentials.issue().digest,
                nowMs: 190_000,
                credentialLifetimeMs: 800_000,
            });
            const otherSession = transaction.sessions.createCustomerSession({
                sessionId: OTHER_SESSION_ID,
                userId: USER_ID,
                customerId: CUSTOMER_ID,
                createdAtMs: 180_000,
                idleTimeoutMs: 900_000,
                absoluteExpiresAtMs: 1_000_000,
                authenticationConnectionId: null,
                authenticationEvidence: null,
            });
            const otherFamily = transaction.sessions.createCustomerRefreshFamily({
                familyId: OTHER_FAMILY_ID,
                sessionId: OTHER_SESSION_ID,
                initialCredentialDigest: credentials.issue().digest,
                nowMs: 180_000,
                credentialLifetimeMs: 800_000,
            });

            if (!session || sessionFamily.status !== 'created' || !otherSession || otherFamily.status !== 'created') {
                throw new Error('Logout session fixture could not be created.');
            }
        });

        await run(runtime, filename);
    } finally {
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};

const withConnection = <T>(
    filename: string,
    run: (connection: SqliteUnitOfWorkAdapter<undefined>['connectionForInfrastructure']) => T
): T => {
    const adapter = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        return run(adapter.connectionForInfrastructure);
    } finally {
        adapter.close();
    }
};
