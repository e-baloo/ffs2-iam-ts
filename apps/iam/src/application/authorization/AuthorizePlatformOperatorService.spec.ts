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
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import type { CustomerAccessTokenClaims } from '../ports/CustomerAccessTokenPort';
import type { OperatorAccessTokenClaims } from '../ports/OperatorAccessTokenPort';
import { AuthorizePlatformOperatorService } from './AuthorizePlatformOperatorService';

const ALPHA = parseCustomerId('1000000001');
const NOW_SECONDS = 1_000;
const FRESH_PROOF_MS = 900_000; // 100 s old at NOW
const STALE_PROOF_MS = 600_000; // 400 s old at NOW
const SESSIONS = {
    operator: '018f47a2-7b3c-7def-8abc-00000000b001',
    plain: '018f47a2-7b3c-7def-8abc-00000000b002',
    revoked: '018f47a2-7b3c-7def-8abc-00000000b003',
} as const;

const claimsFor = (userId: string, sessionId: string): CustomerAccessTokenClaims =>
    Object.freeze({
        userId,
        sessionId: parseUuidV7(sessionId),
        customerId: ALPHA,
        userSecurityEpoch: 0,
        issuedAtSeconds: parseUnixTimestampSeconds(990),
        notBeforeSeconds: parseUnixTimestampSeconds(990),
        expiresAtSeconds: parseUnixTimestampSeconds(1_100),
    });

const TOKENS: Readonly<Record<string, CustomerAccessTokenClaims>> = {
    operator: claimsFor('operator', SESSIONS.operator),
    plain: claimsFor('plain', SESSIONS.plain),
};

const OPERATOR_SESSIONS = {
    operator: '018f47a2-7b3c-7def-8abc-00000000c001',
    plain: '018f47a2-7b3c-7def-8abc-00000000c002',
} as const;
const operatorClaimsFor = (userId: string, sessionId: string): OperatorAccessTokenClaims =>
    Object.freeze({
        userId,
        sessionId: parseUuidV7(sessionId),
        userSecurityEpoch: 0,
        issuedAtSeconds: parseUnixTimestampSeconds(990),
        notBeforeSeconds: parseUnixTimestampSeconds(990),
        expiresAtSeconds: parseUnixTimestampSeconds(1_100),
    });
const OPERATOR_TOKENS: Readonly<Record<string, OperatorAccessTokenClaims>> = {
    'global-operator': operatorClaimsFor('operator', OPERATOR_SESSIONS.operator),
    'global-plain': operatorClaimsFor('plain', OPERATOR_SESSIONS.plain),
};

describe('AuthorizePlatformOperatorService with a global operator session', () => {
    it('allows an operator token without any customer, recording activity on the operator session only', async () => {
        await withFixture(async f => {
            const before = f.operatorActivityMs(OPERATOR_SESSIONS.operator);
            const customerBefore = f.lastActivityMs(SESSIONS.operator);
            const result = await f.operatorService.execute({ accessToken: 'global-operator', requireRecentProof: true });

            expect(result).toMatchObject({
                status: 'allowed',
                principal: { kind: 'operator-session', userId: 'operator', sessionId: OPERATOR_SESSIONS.operator },
            });
            expect(result).not.toHaveProperty('principal.customerId');
            expect(f.operatorActivityMs(OPERATOR_SESSIONS.operator)).toBeGreaterThan(before);
            expect(f.lastActivityMs(SESSIONS.operator)).toBe(customerBefore);
        });
    });

    it('still accepts the customer token, and refuses an operator token when the profile is not configured', async () => {
        await withFixture(async f => {
            await expect(f.operatorService.execute({ accessToken: 'operator', requireRecentProof: true })).resolves.toMatchObject({
                status: 'allowed',
                principal: { customerId: ALPHA },
            });
            await expect(f.service.execute({ accessToken: 'global-operator', requireRecentProof: false })).resolves.toEqual({
                status: 'unauthenticated',
            });
        });
    });

    it('requires an active binding even for an authenticated operator session, and changes nothing otherwise', async () => {
        await withFixture(async f => {
            const before = f.operatorActivityMs(OPERATOR_SESSIONS.plain);

            await expect(f.operatorService.execute({ accessToken: 'global-plain', requireRecentProof: false })).resolves.toEqual({
                status: 'denied',
                reason: 'not-operator',
            });
            f.sql("UPDATE platform_operator_bindings SET status = 'revoked', revoked_at_ms = 950000");
            await expect(f.operatorService.execute({ accessToken: 'global-operator', requireRecentProof: false })).resolves.toEqual({
                status: 'denied',
                reason: 'not-operator',
            });
            expect(f.operatorActivityMs(OPERATOR_SESSIONS.plain)).toBe(before);
        });
    });

    it('applies strict recent-proof freshness from the operator session evidence', async () => {
        await withFixture(async f => {
            f.sql(`UPDATE operator_sessions SET authenticated_at_ms = ${STALE_PROOF_MS}`);

            await expect(f.operatorService.execute({ accessToken: 'global-operator', requireRecentProof: false })).resolves.toMatchObject({
                status: 'allowed',
            });
            await expect(f.operatorService.execute({ accessToken: 'global-operator', requireRecentProof: true })).resolves.toEqual({
                status: 'denied',
                reason: 'recent-proof-required',
            });
        });
    });

    it('is unauthenticated for revoked, stale-epoch, suspended, expired and forged operator sessions', async () => {
        await withFixture(async f => {
            const unauthenticated = { status: 'unauthenticated' };
            const attempt = () => f.operatorService.execute({ accessToken: 'global-operator', requireRecentProof: false });

            await expect(f.operatorService.execute({ accessToken: 'forged', requireRecentProof: false })).resolves.toEqual(unauthenticated);

            f.sql('UPDATE users SET security_epoch = 1');
            await expect(attempt()).resolves.toEqual(unauthenticated);
            f.sql('UPDATE users SET security_epoch = 0');

            f.sql("UPDATE users SET status = 'suspended' WHERE user_id = 'operator'");
            await expect(attempt()).resolves.toEqual(unauthenticated);
            f.sql("UPDATE users SET status = 'active'");

            f.sql('UPDATE operator_sessions SET idle_expires_at_ms = 1000000 WHERE user_id = \'operator\'');
            await expect(attempt()).resolves.toEqual(unauthenticated);
            f.sql('UPDATE operator_sessions SET idle_expires_at_ms = 1500000');

            await expect(attempt()).resolves.toMatchObject({ status: 'allowed' });
            f.sql(`UPDATE operator_sessions SET revoked_at_ms = 950000 WHERE session_id = '${OPERATOR_SESSIONS.operator}'`);
            await expect(attempt()).resolves.toEqual(unauthenticated);
        });
    });
});

describe('AuthorizePlatformOperatorService', () => {
    it('allows an active operator and hands back the authenticated principal, recording activity only on allow', async () => {
        await withFixture(async f => {
            const before = f.lastActivityMs(SESSIONS.operator);
            const result = await f.service.execute({ accessToken: 'operator', requireRecentProof: true });

            expect(result).toMatchObject({
                status: 'allowed',
                principal: { userId: 'operator', customerId: ALPHA, sessionId: SESSIONS.operator },
            });
            expect(JSON.stringify(result)).not.toContain('"operator-token"');
            expect(f.lastActivityMs(SESSIONS.operator)).toBeGreaterThan(before);
        });
    });

    it('treats an authenticated non-operator as not-operator, whatever else they hold, and changes nothing', async () => {
        await withFixture(async f => {
            const before = f.lastActivityMs(SESSIONS.plain);

            await expect(f.service.execute({ accessToken: 'plain', requireRecentProof: true })).resolves.toEqual({
                status: 'denied',
                reason: 'not-operator',
            });
            expect(f.lastActivityMs(SESSIONS.plain)).toBe(before);

            // A revoked binding is not an operator any more.
            f.sql("UPDATE platform_operator_bindings SET status = 'revoked', revoked_at_ms = 950000");
            await expect(f.service.execute({ accessToken: 'operator', requireRecentProof: false })).resolves.toEqual({
                status: 'denied',
                reason: 'not-operator',
            });
        });
    });

    it('applies strict recent-proof freshness only when required', async () => {
        await withFixture(async f => {
            f.sql(`UPDATE session_authentication_evidence SET authenticated_at_ms = ${STALE_PROOF_MS}`);

            await expect(f.service.execute({ accessToken: 'operator', requireRecentProof: false })).resolves.toMatchObject({ status: 'allowed' });

            const before = f.lastActivityMs(SESSIONS.operator);

            await expect(f.service.execute({ accessToken: 'operator', requireRecentProof: true })).resolves.toEqual({
                status: 'denied',
                reason: 'recent-proof-required',
            });
            expect(f.lastActivityMs(SESSIONS.operator)).toBe(before);

            // Exactly PT5M plus the provider clock bound is not "strictly younger than PT5M".
            f.sql(`UPDATE session_authentication_evidence SET authenticated_at_ms = ${NOW_SECONDS * 1_000 - 300_000}`);
            await expect(f.service.execute({ accessToken: 'operator', requireRecentProof: true })).resolves.toMatchObject({
                status: 'denied',
            });
        });
    });

    it('is unauthenticated for bad tokens and for revoked, stale-epoch, suspended or non-member sessions', async () => {
        await withFixture(async f => {
            const unauthenticated = { status: 'unauthenticated' };

            await expect(f.service.execute({ accessToken: 'forged', requireRecentProof: false })).resolves.toEqual(unauthenticated);
            await expect(f.service.execute({ accessToken: '', requireRecentProof: false })).resolves.toEqual(unauthenticated);
            await expect(f.service.execute(undefined as never)).resolves.toEqual(unauthenticated);

            f.sql('UPDATE users SET security_epoch = 1');
            await expect(f.service.execute({ accessToken: 'operator', requireRecentProof: false })).resolves.toEqual(unauthenticated);
            f.sql('UPDATE users SET security_epoch = 0');

            f.sql("UPDATE users SET status = 'suspended' WHERE user_id = 'operator'");
            await expect(f.service.execute({ accessToken: 'operator', requireRecentProof: false })).resolves.toEqual(unauthenticated);
            f.sql("UPDATE users SET status = 'active'");

            f.sql("UPDATE customer_memberships SET status = 'suspended' WHERE user_id = 'operator'");
            await expect(f.service.execute({ accessToken: 'operator', requireRecentProof: false })).resolves.toEqual(unauthenticated);
            f.sql("UPDATE customer_memberships SET status = 'active'");

            f.sql(`UPDATE sessions SET revoked_at_ms = 950000 WHERE session_id = '${SESSIONS.operator}'`);
            await expect(f.service.execute({ accessToken: 'operator', requireRecentProof: false })).resolves.toEqual(unauthenticated);
        });
    });

    it('rejects a malformed requirement as invalid-request and an invalid clock bound at construction', async () => {
        await withFixture(async f => {
            await expect(f.service.execute({ accessToken: 'operator', requireRecentProof: 'yes' as never })).resolves.toEqual({
                status: 'denied',
                reason: 'invalid-request',
            });
            expect(() => new AuthorizePlatformOperatorService({} as never, {} as never, { now: () => parseUnixTimestampSeconds(1) }, -1)).toThrow(RangeError);
        });
    });
});

type Fixture = ReturnType<typeof createFixture>;

const withFixture = async (run: (fixture: Fixture) => Promise<void>): Promise<void> => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-platform-operator-authz-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const writer = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        seed(writer);
        await run(createFixture(runtime, writer));
    } finally {
        writer.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};

const createFixture = (runtime: SqliteApplicationRuntime, writer: SqliteUnitOfWorkAdapter<undefined>) => {
    const db = writer.connectionForInfrastructure;

    const customerVerifier = { verifyCustomerAccessToken: async (token: string) => TOKENS[token] } as never;
    const clock = { now: () => parseUnixTimestampSeconds(NOW_SECONDS) };

    return {
        service: new AuthorizePlatformOperatorService(customerVerifier, runtime, clock, 1_000),
        operatorService: new AuthorizePlatformOperatorService(
            customerVerifier,
            runtime,
            clock,
            1_000,
            { verifyOperatorAccessToken: async (token: string) => OPERATOR_TOKENS[token] }
        ),
        operatorActivityMs: (sessionId: string) =>
            (db.prepare('SELECT last_activity_at_ms FROM operator_sessions WHERE session_id = ?').get(sessionId) as { last_activity_at_ms: number })
                .last_activity_at_ms,
        sql: (statement: string) => void db.exec(statement),
        lastActivityMs: (sessionId: string) =>
            (db.prepare('SELECT last_activity_at_ms FROM sessions WHERE session_id = ?').get(sessionId) as { last_activity_at_ms: number })
                .last_activity_at_ms,
    };
};

const seed = (writer: SqliteUnitOfWorkAdapter<undefined>): void => {
    const db = writer.connectionForInfrastructure;

    db.prepare("INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, 'Alpha', 'active', 1, 1)").run(ALPHA);

    for (const userId of ['operator', 'plain']) {
        db.prepare("INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, 'active', 0, 1, 1)").run(userId);
        db.prepare("INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, 'active', 1, 1)").run(userId, ALPHA);
    }

    db.prepare("INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms) VALUES ('operator', 'active', 1, NULL)").run();

    const session = db.prepare(`
        INSERT INTO sessions (
            session_id, user_id, customer_id, user_security_epoch, created_at_ms, last_activity_at_ms,
            idle_timeout_ms, idle_expires_at_ms, absolute_expires_at_ms, revoked_at_ms, version, authentication_connection_id
        ) VALUES (?, ?, ?, 0, 900000, 900000, 600000, 1500000, 5000000, NULL, 0, 'human-connection-v1')
    `);
    const evidence = db.prepare(`
        INSERT INTO session_authentication_evidence (
            session_id, proof_version, proof_method, proof_user_verified, authenticated_at_ms, timestamp_precision_ms
        ) VALUES (?, 1, 'webauthn', 1, ?, 1000)
    `);

    for (const [userId, sessionId] of [
        ['operator', SESSIONS.operator],
        ['plain', SESSIONS.plain],
    ] as const) {
        session.run(sessionId, userId, ALPHA);
        evidence.run(sessionId, FRESH_PROOF_MS);
    }

    // Global operator sessions: no customer, no membership; `plain` has a session but no binding.
    const operatorSession = db.prepare(`
        INSERT INTO operator_sessions (
            session_id, user_id, user_security_epoch, created_at_ms, last_activity_at_ms, idle_timeout_ms,
            idle_expires_at_ms, absolute_expires_at_ms, authentication_connection_id, proof_version, proof_method,
            proof_user_verified, authenticated_at_ms, timestamp_precision_ms
        ) VALUES (?, ?, 0, 900000, 900000, 600000, 1500000, 5000000, 'operator-connection', 1, 'webauthn', 1, ?, 1000)
    `);

    operatorSession.run(OPERATOR_SESSIONS.operator, 'operator', FRESH_PROOF_MS);
    operatorSession.run(OPERATOR_SESSIONS.plain, 'plain', FRESH_PROOF_MS);
};
