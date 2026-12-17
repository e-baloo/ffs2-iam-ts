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

import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { CatalogOperatorSessionAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogOperatorSessionAuditEventFactoryAdapter';
import { JoseOperatorAccessTokenAdapter } from '../../adapters/outbound/crypto/JoseOperatorAccessTokenAdapter';
import { JoseOperatorAccessTokenVerifierAdapter } from '../../adapters/outbound/crypto/JoseOperatorAccessTokenVerifierAdapter';
import { NodeRefreshCredentialAdapter } from '../../adapters/outbound/crypto/NodeRefreshCredentialAdapter';
import { NodeUuidV7Adapter } from '../../adapters/outbound/crypto/NodeUuidV7Adapter';
import { Iso8601DurationParserAdapter } from '../../adapters/outbound/durations/Iso8601DurationParserAdapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import type { VerifiedAuthenticationEvidence } from '../authentication/AuthenticationEvidencePort';
import type { OperatorAccessTokenPort } from '../ports/OperatorAccessTokenPort';
import { AuthenticateOperatorAccessTokenService } from './AuthenticateOperatorAccessTokenService';
import { CreateOperatorSessionService } from './CreateOperatorSessionService';
import { LogoutOperatorSessionService } from './LogoutOperatorSessionService';
import { RefreshOperatorSessionService } from './RefreshOperatorSessionService';

const NOW = 1_000_000;
const ISSUER = 'https://operator-idp.example.test/realms/operators';
const CONNECTION = 'operator-connection';
const HOUR_MS = 3_600_000;
const FRESH_PROOF_MS = (NOW - 60) * 1_000;
const STALE_PROOF_MS = (NOW - 400) * 1_000;

describe('global operator session lifecycle', () => {
    describe('creation', () => {
        it('creates the session, its refresh family and a verifiable operator token from the global profile, audited at platform scope', async () => {
            await withFixture(async f => {
                const result = await f.create();

                expect(result).toMatchObject({
                    status: 'created',
                    value: { userId: 'operator', accessTokenExpiresAtMs: (NOW + 3_600) * 1_000, refreshCredentialExpiresAtMs: (NOW + 3_600) * 1_000 },
                });
                const value = (result as Extract<typeof result, { status: 'created' }>).value;

                expect(f.row('SELECT * FROM operator_sessions')).toMatchObject({
                    session_id: value.sessionId,
                    user_id: 'operator',
                    user_security_epoch: 0,
                    created_at_ms: NOW * 1_000,
                    absolute_expires_at_ms: (NOW + 3_600) * 1_000,
                    idle_expires_at_ms: (NOW + 3_600) * 1_000,
                    authentication_connection_id: CONNECTION,
                    authenticated_at_ms: FRESH_PROOF_MS,
                    revoked_at_ms: null,
                });
                // A global operator session never touches the customer session tables.
                expect(f.count('sessions')).toBe(0);
                expect(f.count('operator_refresh_families')).toBe(1);
                // Only the digest of the refresh credential is persisted.
                expect(JSON.stringify(f.rows('SELECT * FROM operator_refresh_credentials'))).not.toContain(value.refreshCredential);
                expect(f.audit()).toMatchObject([
                    {
                        action: 'session.operator.created',
                        reasonCode: 'completed',
                        origin: 'internal',
                        actor: { kind: 'platform-operator', id: 'operator' },
                        subject: { type: 'operator-session', id: 'operator' },
                        scope: { kind: 'platform' },
                    },
                ]);
                expect(JSON.stringify(f.audit())).not.toContain(value.sessionId);
                expect(JSON.stringify(f.audit())).not.toContain(value.accessToken);

                await expect(f.authenticate(value.accessToken)).resolves.toMatchObject({
                    status: 'authenticated',
                    principal: { kind: 'operator-session', userId: 'operator', sessionId: value.sessionId, authenticationConnectionId: CONNECTION },
                });
            });
        });

        it.each([
            ['an identity that does not map to the User', (f: Fixture) => f.create({ subject: 'someone-else' })],
            ['a User without an operator binding', (f: Fixture) => f.create({ userId: 'plain', subject: 'sub-plain' })],
            ['a revoked operator binding', (f: Fixture) => (f.sql("UPDATE platform_operator_bindings SET status = 'revoked', revoked_at_ms = 5"), f.create())],
            ['a suspended User', (f: Fixture) => (f.sql("UPDATE users SET status = 'suspended'"), f.create())],
            ['an unknown User', (f: Fixture) => f.create({ userId: 'ghost' })],
        ])('refuses %s with one audited denial and no session', async (_name, attempt) => {
            await withFixture(async f => {
                const result = await attempt(f);

                expect(result).toEqual({ status: 'denied', reasonCode: 'operator-session-creation-unavailable', auditPersisted: true });
                expect(f.count('operator_sessions')).toBe(0);
                expect(f.count('operator_refresh_families')).toBe(0);
                expect(f.audit()).toMatchObject([{ action: 'session.operator.creation_denied', reasonCode: 'operator-session-creation-unavailable', scope: { kind: 'platform' } }]);
            });
        });

        it('requires strictly fresh phishing-resistant proof', async () => {
            await withFixture(async f => {
                await expect(f.create({ authenticatedAtMs: STALE_PROOF_MS })).resolves.toEqual({
                    status: 'denied',
                    reasonCode: 'authentication-proof-stale',
                    auditPersisted: true,
                });
                expect(f.count('operator_sessions')).toBe(0);
                expect(f.audit()).toMatchObject([{ action: 'session.operator.creation_denied', reasonCode: 'authentication-proof-stale' }]);
            });
        });

        it('voids a token whose epoch changed between signing and the write transaction', async () => {
            await withFixture(
                async f => {
                    await expect(f.create()).resolves.toMatchObject({ status: 'denied', reasonCode: 'operator-session-creation-unavailable' });
                    expect(f.count('operator_sessions')).toBe(0);
                },
                { beforeSign: f => f.sql("UPDATE users SET security_epoch = 1 WHERE user_id = 'operator'") }
            );
        });

        it('fails closed when the signer is unavailable, leaving nothing behind', async () => {
            await withFixture(
                async f => {
                    await expect(f.create()).rejects.toThrow('signer down');
                    expect(f.count('operator_sessions')).toBe(0);
                    expect(f.audit()).toEqual([]);
                },
                { signerFails: true }
            );
        });

        it('rejects malformed commands before any effect', async () => {
            await withFixture(async f => {
                await expect(f.create({ userId: '' })).rejects.toThrow(TypeError);
                await expect(f.create({ connection: ' padded ' })).rejects.toThrow(TypeError);
                await expect(f.create({ connection: 'x'.repeat(129) })).rejects.toThrow(TypeError);
                await expect(f.create({ origin: '' })).rejects.toThrow(TypeError);
                expect(f.audit()).toEqual([]);
            });
        });
    });

    describe('refresh', () => {
        it('rotates the credential once, issues a fresh token and never extends the session deadlines', async () => {
            await withFixture(async f => {
                const created = await f.created();
                f.setNow(NOW + 600);

                const refreshed = await f.refresh(created.refreshCredential);

                expect(refreshed).toMatchObject({
                    status: 'rotated',
                    value: {
                        sessionId: created.sessionId,
                        userId: 'operator',
                        // Clamped to the original absolute deadline, not now + 1h.
                        accessTokenExpiresAtMs: (NOW + 3_600) * 1_000,
                        refreshCredentialExpiresAtMs: (NOW + 3_600) * 1_000,
                    },
                });
                const next = (refreshed as Extract<typeof refreshed, { status: 'rotated' }>).value;
                expect(next.refreshCredential).not.toBe(created.refreshCredential);
                expect(f.row('SELECT absolute_expires_at_ms FROM operator_sessions')).toEqual({ absolute_expires_at_ms: (NOW + 3_600) * 1_000 });
                await expect(f.authenticate(next.accessToken)).resolves.toMatchObject({ status: 'authenticated' });
                // Rotation is not an audited state transition: only the creation event exists.
                expect(f.audit().map(e => e.action)).toEqual(['session.operator.created']);
            });
        });

        it('detects replay of a consumed credential: denied, session and family revoked, one replay event', async () => {
            await withFixture(async f => {
                const created = await f.created();
                f.setNow(NOW + 10);
                const first = (await f.refresh(created.refreshCredential)) as Extract<Awaited<ReturnType<Fixture['refresh']>>, { status: 'rotated' }>;
                f.setNow(NOW + 20);

                await expect(f.refresh(created.refreshCredential)).resolves.toEqual({
                    status: 'denied',
                    reasonCode: 'refresh-credential-unavailable',
                    auditPersisted: true,
                });
                expect(f.row('SELECT revoked_at_ms FROM operator_sessions')).toEqual({ revoked_at_ms: (NOW + 20) * 1_000 });
                expect(f.row('SELECT revoked_at_ms FROM operator_refresh_families')).toEqual({ revoked_at_ms: (NOW + 20) * 1_000 });
                expect(f.audit().map(e => [e.action, e.reasonCode, e.scope])).toEqual([
                    ['session.operator.created', 'completed', { kind: 'platform' }],
                    ['session.operator.refresh_replay_detected', 'refresh-credential-reuse', { kind: 'platform' }],
                ]);
                // The successor and the access token of the revoked session are dead too.
                await expect(f.refresh(first.value.refreshCredential)).resolves.toMatchObject({ status: 'denied' });
                await expect(f.authenticate(first.value.accessToken)).resolves.toEqual({ status: 'unauthenticated' });
            });
        });

        it.each([
            ['an unknown credential', async (f: Fixture) => (await f.created(), f.refresh(new NodeRefreshCredentialAdapter().issue().value))],
            ['a revoked operator binding', mutateThenRefresh("UPDATE platform_operator_bindings SET status = 'revoked', revoked_at_ms = 5")],
            ['a suspended User', mutateThenRefresh("UPDATE users SET status = 'suspended'")],
            ['a changed security epoch', mutateThenRefresh('UPDATE users SET security_epoch = 1')],
        ])('denies %s without consuming anything or auditing', async (_name, attempt) => {
            await withFixture(async f => {
                const result = await attempt(f);

                expect(result).toEqual({ status: 'denied', reasonCode: 'refresh-credential-unavailable' });
                expect(f.rows('SELECT consumed_at_ms FROM operator_refresh_credentials').every(row => row.consumed_at_ms === null)).toBe(true);
                expect(f.audit().every(e => e.action === 'session.operator.created')).toBe(true);
            });
        });

        it('denies an expired credential and a logged-out session', async () => {
            await withFixture(async f => {
                const created = await f.created();
                f.setNow(NOW + 3_600);
                await expect(f.refresh(created.refreshCredential)).resolves.toMatchObject({ status: 'denied' });
            });
            await withFixture(async f => {
                const created = await f.created();
                await f.logout(created.accessToken);
                await expect(f.refresh(created.refreshCredential)).resolves.toMatchObject({ status: 'denied' });
            });
        });

        it('propagates a signer failure without consuming the credential', async () => {
            await withFixture(async f => {
                const created = await f.created();
                f.failSigner();

                await expect(f.refresh(created.refreshCredential)).rejects.toThrow('signer down');
                expect(f.rows('SELECT consumed_at_ms FROM operator_refresh_credentials')).toEqual([{ consumed_at_ms: null }]);
            });
        });

        it('rejects malformed commands', async () => {
            await withFixture(async f => {
                await expect(f.refresh('')).rejects.toThrow(TypeError);
                await expect(f.refresh('x', { origin: '' })).rejects.toThrow(TypeError);
            });
        });
    });

    describe('logout and authentication', () => {
        it('logs out once: session and family revoked, the token no longer authenticates, one audited event', async () => {
            await withFixture(async f => {
                const created = await f.created();

                await expect(f.logout(created.accessToken)).resolves.toEqual({ status: 'logged-out' });
                expect(f.row('SELECT revoked_at_ms FROM operator_sessions')).toEqual({ revoked_at_ms: NOW * 1_000 });
                expect(f.row('SELECT revoked_at_ms FROM operator_refresh_families')).toEqual({ revoked_at_ms: NOW * 1_000 });
                await expect(f.authenticate(created.accessToken)).resolves.toEqual({ status: 'unauthenticated' });
                expect(f.audit().map(e => [e.action, e.reasonCode, e.actor, e.scope])).toEqual([
                    ['session.operator.created', 'completed', { kind: 'platform-operator', id: 'operator' }, { kind: 'platform' }],
                    ['session.operator.logout', 'completed', { kind: 'platform-operator', id: 'operator' }, { kind: 'platform' }],
                ]);

                await expect(f.logout(created.accessToken)).resolves.toEqual({
                    status: 'denied',
                    reasonCode: 'session-not-found',
                    auditPersisted: true,
                });
                expect(f.audit().at(-1)).toMatchObject({ action: 'session.operator.logout_denied', reasonCode: 'session-not-found' });
                expect(f.audit().at(-1)).not.toHaveProperty('subject');
            });
        });

        it('lets a demoted operator end their own session, since authentication does not need the binding', async () => {
            await withFixture(async f => {
                const created = await f.created();
                f.sql("UPDATE platform_operator_bindings SET status = 'revoked', revoked_at_ms = 5");

                await expect(f.authenticate(created.accessToken)).resolves.toMatchObject({ status: 'authenticated' });
                await expect(f.logout(created.accessToken)).resolves.toEqual({ status: 'logged-out' });
            });
        });

        it('refuses garbage, foreign and empty tokens with audited denials', async () => {
            await withFixture(async f => {
                await expect(f.logout('a.b.c')).resolves.toMatchObject({ status: 'denied', reasonCode: 'session-not-found', auditPersisted: true });
                await expect(f.logout('')).resolves.toMatchObject({ status: 'denied', reasonCode: 'invalid-command', auditPersisted: true });
                await expect(f.authenticate('')).resolves.toEqual({ status: 'unauthenticated' });
                expect(f.audit().map(e => e.reasonCode)).toEqual(['session-not-found', 'invalid-command']);
            });
        });

        it('stops authenticating once the User is suspended, the epoch moves, or a deadline passes', async () => {
            for (const mutate of [
                (f: Fixture) => f.sql("UPDATE users SET status = 'suspended'"),
                (f: Fixture) => f.sql('UPDATE users SET security_epoch = 1'),
                (f: Fixture) => f.setNow(NOW + 3_600),
            ]) {
                await withFixture(async f => {
                    const created = await f.created();
                    await expect(f.authenticate(created.accessToken)).resolves.toMatchObject({ status: 'authenticated' });

                    mutate(f);

                    await expect(f.authenticate(created.accessToken)).resolves.toEqual({ status: 'unauthenticated' });
                });
            }
        });
    });
});

type Fixture = Awaited<ReturnType<typeof createFixture>>;

/** The session exists first; only then does the User or binding change, as in a real demotion. */
const mutateThenRefresh = (statement: string) => async (f: Fixture) => {
    const created = await f.created();
    f.sql(statement);

    return f.refresh(created.refreshCredential);
};

const createFixture = (options: { beforeSign?: (fixture: { sql: (statement: string) => void }) => void; signerFails?: boolean }, directory: string) => {
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const writer = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);
    const db = writer.connectionForInfrastructure;
    const keyPair = generateKeyPairSync('rsa', { modulusLength: 2_048 });
    const realSigner = new JoseOperatorAccessTokenAdapter({
        issuer: 'https://iam.example.test',
        audience: 'ffs2-iam-operator',
        keyId: 'iam-key',
        privateKey: keyPair.privateKey,
    });
    const verifier = new JoseOperatorAccessTokenVerifierAdapter({
        issuer: 'https://iam.example.test',
        audience: 'ffs2-iam-operator',
        verificationKeys: [{ keyId: 'iam-key', publicKey: keyPair.publicKey }],
    });
    let nowSeconds = NOW;
    let signerFails = options.signerFails === true;
    const sql = (statement: string) => void db.exec(statement);
    const signer: OperatorAccessTokenPort = {
        issueOperatorAccessToken: async claims => {
            if (signerFails) {
                throw new Error('signer down');
            }

            options.beforeSign?.({ sql });
            return realSigner.issueOperatorAccessToken(claims);
        },
    };
    const clock = { now: () => parseUnixTimestampSeconds(nowSeconds) };
    const uuidV7 = new NodeUuidV7Adapter();
    const auditEvents = new CatalogOperatorSessionAuditEventFactoryAdapter(uuidV7);
    const credentials = new NodeRefreshCredentialAdapter();
    const parser = new Iso8601DurationParserAdapter();
    const authenticator = new AuthenticateOperatorAccessTokenService(verifier, runtime, clock);
    const creator = new CreateOperatorSessionService(runtime, clock, auditEvents, uuidV7, credentials, signer, parser, 0);
    const refresher = new RefreshOperatorSessionService(runtime, clock, auditEvents, credentials, { log: () => undefined }, signer, parser);
    const logoutService = new LogoutOperatorSessionService(runtime, authenticator, clock, auditEvents);

    for (const [userId, subject] of [
        ['operator', 'sub-operator'],
        ['plain', 'sub-plain'],
    ] as const) {
        db.prepare('INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, ?, 0, 1, 1)').run(userId, 'active');
        db.prepare('INSERT INTO external_identities (issuer, subject, user_id, created_at_ms) VALUES (?, ?, ?, 1)').run(ISSUER, subject, userId);
    }

    db.prepare("INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms) VALUES ('operator', 'active', 1, NULL)").run();

    const evidence = (subject: string, authenticatedAtMs: number): VerifiedAuthenticationEvidence => ({
        issuer: ISSUER,
        subject,
        proof: { version: 1, method: 'webauthn', uv: true, authenticated_at_ms: authenticatedAtMs },
        timestampPrecisionMs: 1_000,
    });
    const create = (
        input: { userId?: string; subject?: string; authenticatedAtMs?: number; connection?: string; origin?: string } = {}
    ) =>
        creator.execute({
            userId: input.userId ?? 'operator',
            verifiedAuthenticationEvidence: evidence(input.subject ?? 'sub-operator', input.authenticatedAtMs ?? FRESH_PROOF_MS),
            authenticationConnectionId: input.connection ?? CONNECTION,
            auditContext: { origin: (input.origin ?? 'internal') as 'internal' },
        });

    return {
        create,
        created: async () => {
            const result = await create();

            if (result.status !== 'created') {
                throw new Error(`creation was denied: ${result.reasonCode}`);
            }

            return result.value;
        },
        refresh: (refreshCredential: string, input: { origin?: string } = {}) =>
            refresher.execute({ refreshCredential, auditContext: { origin: (input.origin ?? 'internal') as 'internal' } }),
        logout: (accessToken: string) => logoutService.execute({ accessToken, auditContext: { origin: 'internal' } }),
        authenticate: (accessToken: string) => authenticator.execute({ accessToken }),
        setNow: (value: number) => {
            nowSeconds = value;
        },
        failSigner: () => {
            signerFails = true;
        },
        sql,
        row: (statement: string) => db.prepare(statement).get() as Record<string, unknown>,
        rows: (statement: string) => db.prepare(statement).all() as Record<string, unknown>[],
        count: (table: string) => (db.prepare(`SELECT count(*) AS count FROM ${table}`).get() as { count: number }).count,
        audit: (): readonly Record<string, unknown>[] =>
            (db.prepare('SELECT payload_json FROM outbox_events ORDER BY created_at_ms, rowid').all() as readonly { payload_json: string }[]).map(
                row => JSON.parse(row.payload_json) as Record<string, unknown>
            ),
        close: () => {
            writer.close();
            runtime.onApplicationShutdown();
        },
    };
};

const withFixture = async (
    run: (fixture: Fixture) => Promise<void>,
    options: { beforeSign?: (fixture: { sql: (statement: string) => void }) => void; signerFails?: boolean } = {}
): Promise<void> => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-operator-session-'));
    const fixture = createFixture(options, directory);

    try {
        await run(fixture);
    } finally {
        fixture.close();
        rmSync(directory, { recursive: true, force: true });
    }
};
