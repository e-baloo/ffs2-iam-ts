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
import { AuthenticateCustomerAccessTokenService } from '../authentication/AuthenticateCustomerAccessTokenService';
import type { CustomerAccessTokenClaims, CustomerAccessTokenPort, CustomerAccessTokenVerifierPort } from '../ports/CustomerAccessTokenPort';
import type { AuditFailureLoggerPort } from '../ports/AuditFailureLoggerPort';
import { CatalogCustomerSessionAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogCustomerSessionAuditEventFactoryAdapter';
import { DefaultConfigAdapter } from '../../adapters/outbound/config/DefaultConfigAdapter';
import { Iso8601DurationParserAdapter } from '../../adapters/outbound/durations/Iso8601DurationParserAdapter';
import { NodeRefreshCredentialAdapter } from '../../adapters/outbound/crypto/NodeRefreshCredentialAdapter';
import { NodeUuidV7Adapter } from '../../adapters/outbound/crypto/NodeUuidV7Adapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseUuidV7 } from '../../types/UuidV7';
import { SwitchCustomerSessionService } from './SwitchCustomerSessionService';

const USER_ID = 'user-switch-1';
const SOURCE_CUSTOMER_ID = '1000000001';
const TARGET_CUSTOMER_ID = '1000000002';
const SOURCE_SESSION_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ab');
const SOURCE_FAMILY_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ac');
const OTHER_SESSION_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ad');
const OTHER_FAMILY_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ae');
const ACCESS_TOKEN = 'synthetic-current-access-token';
const REFRESH_CONNECTION_ID = 'human-connection-v1';
const ISSUER = 'https://keycloak.example.test/oidc';

const oldClaims: CustomerAccessTokenClaims = Object.freeze({
    userId: USER_ID,
    sessionId: SOURCE_SESSION_ID,
    customerId: parseCustomerId(SOURCE_CUSTOMER_ID),
    userSecurityEpoch: 0,
    issuedAtSeconds: parseUnixTimestampSeconds(190),
    notBeforeSeconds: parseUnixTimestampSeconds(190),
    expiresAtSeconds: parseUnixTimestampSeconds(900),
});

describe('SwitchCustomerSessionService', () => {
    it('advances the User epoch and atomically revokes every prior session/family before returning a new customer session', async () => {
        await withRuntime(async (runtime, filename) => {
            const signer: CustomerAccessTokenPort = {
                issueCustomerAccessToken: vi.fn(async () => 'synthetic-new-access-token'),
            };
            const service = createService(runtime, signer);

            const result = await service.execute(command());

            expect(result).toMatchObject({
                status: 'switched',
                value: {
                    accessToken: 'synthetic-new-access-token',
                    sessionId: expect.any(String),
                    refreshCredential: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
                },
            });
            expect(signer.issueCustomerAccessToken).toHaveBeenCalledWith(
                expect.objectContaining({
                    userId: USER_ID,
                    customerId: parseCustomerId(TARGET_CUSTOMER_ID),
                    userSecurityEpoch: 1,
                })
            );

            const state = readSwitchState(runtime, filename, result.status === 'switched' ? result.value.sessionId : '');
            expect(state.userEpoch).toBe(1);
            expect(state.oldSession).toMatchObject({ revoked_at_ms: 200_000 });
            expect(state.oldFamily).toMatchObject({ revoked_at_ms: 200_000 });
            expect(state.otherOldSession).toMatchObject({ revoked_at_ms: 200_000 });
            expect(state.otherOldFamily).toMatchObject({ revoked_at_ms: 200_000 });
            expect(state.newSession).toMatchObject({
                user_id: USER_ID,
                customer_id: TARGET_CUSTOMER_ID,
                user_security_epoch: 1,
                revoked_at_ms: null,
                authentication_connection_id: REFRESH_CONNECTION_ID,
            });
            expect(state.newFamily).toMatchObject({ revoked_at_ms: null });
            expect(state.audit).toEqual([
                {
                    action: 'session.customer.created',
                    reason_code: 'completed',
                    actor_kind: 'user',
                    actor_id: USER_ID,
                    subject_type: 'customer-session',
                    subject_id: USER_ID,
                    customer_id: TARGET_CUSTOMER_ID,
                    previous_customer_id: null,
                    target_customer_id: null,
                },
                {
                    action: 'session.customer.switched',
                    reason_code: 'completed',
                    actor_kind: 'user',
                    actor_id: USER_ID,
                    subject_type: 'customer-session',
                    subject_id: USER_ID,
                    customer_id: TARGET_CUSTOMER_ID,
                    previous_customer_id: SOURCE_CUSTOMER_ID,
                    target_customer_id: TARGET_CUSTOMER_ID,
                },
            ]);

            const currentAuth = new AuthenticateCustomerAccessTokenService(
                verifierFor(ACCESS_TOKEN, oldClaims),
                runtime,
                { now: () => parseUnixTimestampSeconds(200) }
            );
            await expect(currentAuth.execute({ accessToken: ACCESS_TOKEN })).resolves.toEqual({
                status: 'unauthenticated',
            });
        });
    });

    it('treats a switch to the already active customer as a no-op without mutation or audit', async () => {
        await withRuntime(async (runtime, filename) => {
            const service = createService(runtime);

            expect(await service.execute(command({ targetCustomerId: SOURCE_CUSTOMER_ID }))).toEqual({
                status: 'unchanged',
            });
            expect(
                runtime.runInTransaction(transaction => transaction.identities.findUserSecurityEpoch(USER_ID))
            ).toBe(0);
            expect(count(filename, 'audit_events')).toBe(0);
        });
    });

    it('does not report a no-op when the session is revoked between token authentication and the no-op check', async () => {
        await withRuntime(async (runtime, filename) => {
            const authenticator = createAuthenticator(runtime, 200);
            const authenticate = authenticator.execute.bind(authenticator);
            vi.spyOn(authenticator, 'execute').mockImplementation(async input => {
                const result = await authenticate(input);

                if (result.status === 'authenticated') {
                    runtime.runInTransaction(transaction => {
                        transaction.identities.advanceUserSecurityEpoch(USER_ID, 0, 200_000);
                        transaction.sessions.revokePriorCustomerSessionsForUser(USER_ID, 0, 200_000);
                    });
                }

                return result;
            });

            expect(await createService(runtime, undefined, 200, authenticator).execute(
                command({ targetCustomerId: SOURCE_CUSTOMER_ID })
            )).toMatchObject({
                status: 'denied',
                reasonCode: 'session-not-found',
                auditPersisted: true,
            });
            expect(runtime.runInTransaction(transaction => transaction.identities.findUserSecurityEpoch(USER_ID))).toBe(1);
            expect(readAuditDenial(filename)).toMatchObject({
                action: 'session.customer.switch_denied',
                reason_code: 'session-not-found',
            });
        });
    });

    it('does not switch after the source access token expires between authentication and the transaction', async () => {
        await withRuntime(async (runtime, filename) => {
            let nowSeconds = 200;
            const authenticator = createAuthenticator(runtime, () => nowSeconds);
            const authenticate = authenticator.execute.bind(authenticator);
            vi.spyOn(authenticator, 'execute').mockImplementation(async input => {
                const result = await authenticate(input);

                if (result.status === 'authenticated') {
                    nowSeconds = 901;
                }

                return result;
            });

            expect(await createService(runtime, undefined, () => nowSeconds, authenticator).execute(command())).toMatchObject({
                status: 'denied',
                reasonCode: 'session-not-found',
                auditPersisted: true,
            });
            expect(runtime.runInTransaction(transaction => transaction.identities.findUserSecurityEpoch(USER_ID))).toBe(0);
            expect(count(filename, "audit_events WHERE action = 'session.customer.switched'")).toBe(0);
        });
    });

    it('audits a denial without switching when the target membership is unavailable', async () => {
        await withRuntime(async (runtime, filename) => {
            setMembershipStatus(filename, 'suspended');
            const service = createService(runtime);

            expect(await service.execute(command())).toEqual({
                status: 'denied',
                reasonCode: 'membership-unavailable',
                auditPersisted: true,
            });
            expect(runtime.runInTransaction(transaction => transaction.identities.findUserSecurityEpoch(USER_ID))).toBe(0);
            expect(count(filename, "audit_events WHERE action = 'session.customer.switched'")).toBe(0);
            expect(readAuditDenial(filename)).toMatchObject({
                action: 'session.customer.switch_denied',
                reason_code: 'membership-unavailable',
                subject_id: USER_ID,
                target_customer_id: null,
            });
        });
    });

    it('denies a target without the exact session-bound OIDC connection approval', async () => {
        await withRuntime(async (runtime, filename) => {
            deactivateTargetConnection(filename);
            const service = createService(runtime);

            expect(await service.execute(command())).toMatchObject({
                status: 'denied',
                reasonCode: 'target-customer-unavailable',
                auditPersisted: true,
            });
            expect(runtime.runInTransaction(transaction => transaction.identities.findUserSecurityEpoch(USER_ID))).toBe(0);
        });
    });

    it('requires the target approval issuer to match the trusted issuer for the configured connection', async () => {
        await withRuntime(async (runtime, filename) => {
            withConnection(filename, connection => {
                connection.prepare(`
                    UPDATE customer_oidc_connection_approvals
                    SET issuer = 'https://other-issuer.example.test/oidc'
                    WHERE customer_id = ? AND connection_id = ?
                `).run(TARGET_CUSTOMER_ID, REFRESH_CONNECTION_ID);
            });

            expect(await createService(runtime).execute(command())).toMatchObject({
                status: 'denied',
                reasonCode: 'target-customer-unavailable',
                auditPersisted: true,
            });
            expect(runtime.runInTransaction(transaction => transaction.identities.findUserSecurityEpoch(USER_ID))).toBe(0);
        });
    });

    it('requires a fresh passkey proof at the customer-switch effect point', async () => {
        await withRuntime(async (runtime, filename) => {
            withConnection(filename, connection => {
                connection.prepare(`
                    UPDATE session_authentication_evidence
                    SET authenticated_at_ms = 1
                    WHERE session_id = ?
                `).run(SOURCE_SESSION_ID);
            });

            expect(await createService(runtime, undefined, 400).execute(command())).toMatchObject({
                status: 'denied',
                reasonCode: 'target-customer-unavailable',
                auditPersisted: true,
            });
            expect(runtime.runInTransaction(transaction => transaction.identities.findUserSecurityEpoch(USER_ID))).toBe(0);
        });
    });

    it('fails closed for legacy sessions that lack the persisted OIDC connection binding', async () => {
        await withRuntime(async (runtime, filename) => {
            withConnection(filename, connection => {
                connection.prepare('UPDATE sessions SET authentication_connection_id = NULL WHERE session_id = ?').run(
                    SOURCE_SESSION_ID
                );
            });

            expect(await createService(runtime).execute(command())).toMatchObject({
                status: 'denied',
                reasonCode: 'target-customer-unavailable',
                auditPersisted: true,
            });
            expect(runtime.runInTransaction(transaction => transaction.identities.findUserSecurityEpoch(USER_ID))).toBe(0);
        });
    });

    it('fails closed when the session connection differs from the currently trusted OIDC connection', async () => {
        await withRuntime(async (runtime, filename) => {
            withConnection(filename, connection => {
                connection.prepare('UPDATE sessions SET authentication_connection_id = ? WHERE session_id = ?').run(
                    'different-connection-v1',
                    SOURCE_SESSION_ID
                );
            });

            expect(await createService(runtime).execute(command())).toMatchObject({
                status: 'denied',
                reasonCode: 'target-customer-unavailable',
                auditPersisted: true,
            });
            expect(runtime.runInTransaction(transaction => transaction.identities.findUserSecurityEpoch(USER_ID))).toBe(0);
        });
    });

    it('rolls back epoch, revocations and replacement session when success audit persistence fails', async () => {
        await withRuntime(async (runtime, filename) => {
            const trigger = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                trigger.connectionForInfrastructure.exec(`
                    CREATE TRIGGER reject_customer_switch_audit
                    BEFORE INSERT ON audit_events
                    WHEN NEW.action = 'session.customer.switched'
                    BEGIN
                        SELECT RAISE(FAIL, 'audit store unavailable');
                    END;
                `);
            } finally {
                trigger.close();
            }

            await expect(createService(runtime).execute(command())).rejects.toThrow('audit store unavailable');
            expect(runtime.runInTransaction(transaction => transaction.identities.findUserSecurityEpoch(USER_ID))).toBe(0);
            expect(runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession(SOURCE_SESSION_ID))?.revokedAtMs).toBe(
                null
            );
            expect(count(filename, 'sessions WHERE customer_id = ?', TARGET_CUSTOMER_ID)).toBe(1);
            expect(withConnection(filename, connection =>
                connection.prepare('SELECT revoked_at_ms FROM sessions WHERE session_id = ?').get(OTHER_SESSION_ID)
            )).toEqual({ revoked_at_ms: null });
            expect(count(filename, 'audit_events')).toBe(0);
        }, { log: vi.fn() });
    });

    it('records an unauthenticated attempt as a redacted switch denial', async () => {
        await withRuntime(async (runtime, filename) => {
            const service = createService(runtime);

            expect(
                await service.execute(command({ accessToken: 'not-a-valid-token' }))
            ).toMatchObject({ status: 'denied', reasonCode: 'session-not-found', auditPersisted: true });
            expect(readAuditDenial(filename)).toMatchObject({
                action: 'session.customer.switch_denied',
                reason_code: 'session-not-found',
                actor_kind: 'system',
                subject_id: null,
                customer_id: null,
                previous_customer_id: null,
                target_customer_id: null,
            });
        });
    });
});

const createService = (
    runtime: SqliteApplicationRuntime,
    signer: CustomerAccessTokenPort = { issueCustomerAccessToken: async () => 'synthetic-new-access-token' },
    nowSeconds: number | (() => number) = 200,
    authenticator = createAuthenticator(runtime, nowSeconds)
): SwitchCustomerSessionService => {
    return new SwitchCustomerSessionService(
        runtime,
        authenticator,
        signer,
        new NodeRefreshCredentialAdapter(),
        new DefaultConfigAdapter(),
        new Iso8601DurationParserAdapter(),
        { now: () => parseUnixTimestampSeconds(typeof nowSeconds === 'function' ? nowSeconds() : nowSeconds) },
            new NodeUuidV7Adapter(),
            new CatalogCustomerSessionAuditEventFactoryAdapter(new NodeUuidV7Adapter()),
            REFRESH_CONNECTION_ID,
            ISSUER,
            1_000
    );
};

const createAuthenticator = (runtime: SqliteApplicationRuntime, nowSeconds: number | (() => number)) => {
    const verifier: CustomerAccessTokenVerifierPort = verifierFor(ACCESS_TOKEN, oldClaims);
    return new AuthenticateCustomerAccessTokenService(verifier, runtime, {
        now: () => parseUnixTimestampSeconds(typeof nowSeconds === 'function' ? nowSeconds() : nowSeconds),
    });
};

const verifierFor = (token: string, claims: CustomerAccessTokenClaims): CustomerAccessTokenVerifierPort => ({
    verifyCustomerAccessToken: async received => (received === token ? claims : undefined),
});

const command = (overrides: Partial<Parameters<SwitchCustomerSessionService['execute']>[0]> = {}) => ({
    accessToken: ACCESS_TOKEN,
    targetCustomerId: TARGET_CUSTOMER_ID,
    auditContext: { origin: 'internal' as const, correlationId: 'switch-correlation-1' },
    ...overrides,
});

const withRuntime = async (
    run: (runtime: SqliteApplicationRuntime, filename: string) => Promise<void>,
    auditFailureLogger: AuditFailureLoggerPort = { log: () => undefined }
): Promise<void> => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-customer-switch-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename, undefined, auditFailureLogger);

    try {
        withConnection(filename, connection => connection.exec(`
                INSERT INTO users (user_id, status, created_at_ms, updated_at_ms)
                VALUES ('${USER_ID}', 'active', 1, 1);
                INSERT INTO external_identities (issuer, subject, user_id, created_at_ms)
                VALUES ('${ISSUER}', 'subject-switch-user', '${USER_ID}', 1);
                INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
                VALUES
                    ('${SOURCE_CUSTOMER_ID}', 'Customer Source', 'active', 1, 1),
                    ('${TARGET_CUSTOMER_ID}', 'Customer Target', 'active', 1, 1);
                INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms)
                VALUES
                    ('${USER_ID}', '${SOURCE_CUSTOMER_ID}', 'active', 1, 1),
                    ('${USER_ID}', '${TARGET_CUSTOMER_ID}', 'active', 1, 1);
                INSERT INTO customer_oidc_connection_approvals (
                    customer_id, connection_id, issuer, status, created_at_ms, updated_at_ms
                ) VALUES
                    ('${SOURCE_CUSTOMER_ID}', '${REFRESH_CONNECTION_ID}', '${ISSUER}', 'active', 1, 1),
                    ('${TARGET_CUSTOMER_ID}', '${REFRESH_CONNECTION_ID}', '${ISSUER}', 'active', 1, 1);
                INSERT INTO customer_human_authentication_policies (
                    customer_id, required_assurance_profile, status, created_at_ms, updated_at_ms
                ) VALUES
                    ('${SOURCE_CUSTOMER_ID}', 'webauthn_uv_v1', 'active', 1, 1),
                    ('${TARGET_CUSTOMER_ID}', 'webauthn_uv_v1', 'active', 1, 1);
            `));

        const initialRefresh = new NodeRefreshCredentialAdapter().issue();
        runtime.runInTransaction(transaction => {
            if (
                !transaction.sessions.createCustomerSession({
                    sessionId: SOURCE_SESSION_ID,
                    userId: USER_ID,
                    customerId: SOURCE_CUSTOMER_ID,
                    createdAtMs: 190_000,
                    idleTimeoutMs: 900_000,
                    absoluteExpiresAtMs: 1_000_000,
                    authenticationConnectionId: REFRESH_CONNECTION_ID,
                    authenticationEvidence: {
                        proof: {
                            version: 1,
                            method: 'webauthn',
                            uv: true,
                            authenticated_at_ms: 190_000,
                        },
                        timestampPrecisionMs: 1_000,
                    },
                })
            ) {
                throw new Error('Switch source session fixture could not be created.');
            }

            const family = transaction.sessions.createCustomerRefreshFamily({
                familyId: SOURCE_FAMILY_ID,
                sessionId: SOURCE_SESSION_ID,
                initialCredentialDigest: initialRefresh.digest,
                nowMs: 190_000,
                credentialLifetimeMs: 800_000,
            });

            if (family.status !== 'created') {
                throw new Error('Switch source refresh fixture could not be created.');
            }

            if (
                !transaction.sessions.createCustomerSession({
                    sessionId: OTHER_SESSION_ID,
                    userId: USER_ID,
                    customerId: TARGET_CUSTOMER_ID,
                    createdAtMs: 180_000,
                    idleTimeoutMs: 900_000,
                    absoluteExpiresAtMs: 1_000_000,
                    authenticationConnectionId: null,
                    authenticationEvidence: null,
                })
            ) {
                throw new Error('Switch secondary session fixture could not be created.');
            }

            const otherFamily = transaction.sessions.createCustomerRefreshFamily({
                familyId: OTHER_FAMILY_ID,
                sessionId: OTHER_SESSION_ID,
                initialCredentialDigest: new NodeRefreshCredentialAdapter().issue().digest,
                nowMs: 180_000,
                credentialLifetimeMs: 800_000,
            });

            if (otherFamily.status !== 'created') {
                throw new Error('Switch secondary refresh fixture could not be created.');
            }
        });

        await run(runtime, filename);
    } finally {
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};

const readSwitchState = (runtime: SqliteApplicationRuntime, filename: string, newSessionId: string) => {
    const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        const sessionQuery = reader.connectionForInfrastructure.prepare(
            'SELECT * FROM sessions WHERE session_id = ?'
        );
        const familyQuery = reader.connectionForInfrastructure.prepare(
            'SELECT * FROM refresh_families WHERE session_id = ?'
        );

        return {
            userEpoch: runtime.runInTransaction(transaction => transaction.identities.findUserSecurityEpoch(USER_ID)),
            oldSession: sessionQuery.get(SOURCE_SESSION_ID),
            oldFamily: familyQuery.get(SOURCE_SESSION_ID),
            otherOldSession: sessionQuery.get(OTHER_SESSION_ID),
            otherOldFamily: familyQuery.get(OTHER_SESSION_ID),
            newSession: sessionQuery.get(newSessionId),
            newFamily: familyQuery.get(newSessionId),
            audit: reader.connectionForInfrastructure
                .prepare(`
                    SELECT action, reason_code, actor_kind, actor_id, subject_type, subject_id, customer_id,
                        previous_customer_id, target_customer_id
                    FROM audit_events ORDER BY rowid
                `)
                .all(),
        };
    } finally {
        reader.close();
    }
};

const count = (filename: string, fromAndWhere: string, ...parameters: unknown[]): number =>
    withConnection(filename, connection =>
        (connection.prepare(`SELECT count(*) AS count FROM ${fromAndWhere}`).get(...parameters) as { count: number }).count
    );

const setMembershipStatus = (filename: string, status: 'active' | 'suspended'): void => {
    withConnection(filename, connection =>
        connection.prepare('UPDATE customer_memberships SET status = ? WHERE user_id = ? AND customer_id = ?').run(
            status,
            USER_ID,
            TARGET_CUSTOMER_ID
        )
    );
};

const deactivateTargetConnection = (filename: string): void => {
    withConnection(filename, connection =>
        connection.prepare(`
            UPDATE customer_oidc_connection_approvals
            SET status = 'revoked'
            WHERE customer_id = ? AND connection_id = ?
        `).run(TARGET_CUSTOMER_ID, REFRESH_CONNECTION_ID)
    );
};

const readAuditDenial = (filename: string) =>
    withConnection(filename, connection => connection.prepare(`
        SELECT action, reason_code, actor_kind, actor_id, subject_id, customer_id,
            previous_customer_id, target_customer_id
        FROM audit_events WHERE action = 'session.customer.switch_denied'
    `).get());

const withConnection = <T>(filename: string, run: (connection: SqliteUnitOfWorkAdapter<undefined>['connectionForInfrastructure']) => T): T => {
    const adapter = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        return run(adapter.connectionForInfrastructure);
    } finally {
        adapter.close();
    }
};
