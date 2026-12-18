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
import { parseUuidV7 } from '../../types/UuidV7';
import type { OperatorAccessTokenClaims } from '../ports/OperatorAccessTokenPort';
import { AuthorizePlatformOperatorService } from './AuthorizePlatformOperatorService';
import { hasActiveOperatorWithFreshProof, type AuthenticatedPlatformOperatorPrincipal } from './PlatformOperatorRecentProof';

const NOW_SECONDS = 1_000;
const FRESH_PROOF_MS = 900_000; // 100 s old at NOW
const STALE_PROOF_MS = 600_000; // 400 s old at NOW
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

describe('AuthorizePlatformOperatorService', () => {
    it('allows an operator token without any customer, recording activity on the operator session only', async () => {
        await withFixture(async f => {
            const before = f.operatorActivityMs(OPERATOR_SESSIONS.operator);
            const result = await f.service.execute({ accessToken: 'global-operator', requireRecentProof: true });

            expect(result).toMatchObject({
                status: 'allowed',
                principal: { kind: 'operator-session', userId: 'operator', sessionId: OPERATOR_SESSIONS.operator },
            });
            expect(result).not.toHaveProperty('principal.customerId');
            expect(f.operatorActivityMs(OPERATOR_SESSIONS.operator)).toBeGreaterThan(before);
        });
    });

    it('hands over a principal that the use-case gate accepts after the guard recorded activity', async () => {
        await withFixture(async f => {
            const result = await f.service.execute({ accessToken: 'global-operator', requireRecentProof: true });

            expect(result.status).toBe('allowed');

            if (result.status !== 'allowed') {
                return;
            }

            // The guard advances the session version before the use case re-derives operator authority in its own transaction.
            expect(f.gate(result.principal)).toBe(true);
            expect(f.gate({ ...result.principal, sessionVersion: result.principal.sessionVersion - 1 })).toBe(false);
        });
    });

    it('requires an active binding even for an authenticated operator session, and changes nothing otherwise', async () => {
        await withFixture(async f => {
            const before = f.operatorActivityMs(OPERATOR_SESSIONS.plain);

            await expect(f.service.execute({ accessToken: 'global-plain', requireRecentProof: false })).resolves.toEqual({
                status: 'denied',
                reason: 'not-operator',
            });
            f.sql("UPDATE platform_operator_bindings SET status = 'revoked', revoked_at_ms = 950000");
            await expect(f.service.execute({ accessToken: 'global-operator', requireRecentProof: false })).resolves.toEqual({
                status: 'denied',
                reason: 'not-operator',
            });
            expect(f.operatorActivityMs(OPERATOR_SESSIONS.plain)).toBe(before);
        });
    });

    it('applies strict recent-proof freshness from the operator session evidence', async () => {
        await withFixture(async f => {
            f.sql(`UPDATE operator_sessions SET authenticated_at_ms = ${STALE_PROOF_MS}`);

            await expect(f.service.execute({ accessToken: 'global-operator', requireRecentProof: false })).resolves.toMatchObject({
                status: 'allowed',
            });
            await expect(f.service.execute({ accessToken: 'global-operator', requireRecentProof: true })).resolves.toEqual({
                status: 'denied',
                reason: 'recent-proof-required',
            });
        });
    });

    it('is unauthenticated for revoked, stale-epoch, suspended, expired and forged operator sessions', async () => {
        await withFixture(async f => {
            const unauthenticated = { status: 'unauthenticated' };
            const attempt = () => f.service.execute({ accessToken: 'global-operator', requireRecentProof: false });

            await expect(f.service.execute({ accessToken: 'forged', requireRecentProof: false })).resolves.toEqual(unauthenticated);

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

describe('AuthorizePlatformOperatorService input handling', () => {
    it('rejects customer-shaped, empty and malformed input without touching any session', async () => {
        await withFixture(async f => {
            const unauthenticated = { status: 'unauthenticated' };

            // The operator verifier knows no customer token, and there is no customer fallback behind it.
            await expect(f.service.execute({ accessToken: 'customer-token', requireRecentProof: false })).resolves.toEqual(unauthenticated);
            await expect(f.service.execute({ accessToken: '', requireRecentProof: false })).resolves.toEqual(unauthenticated);
            await expect(f.service.execute(undefined as never)).resolves.toEqual(unauthenticated);
            await expect(f.service.execute({ accessToken: 'global-operator', requireRecentProof: 'yes' as never })).resolves.toEqual({
                status: 'denied',
                reason: 'invalid-request',
            });
            expect(f.operatorActivityMs(OPERATOR_SESSIONS.operator)).toBe(900_000);
        });
    });

    it('rejects an invalid clock bound at construction', () => {
        expect(() => new AuthorizePlatformOperatorService({} as never, {} as never, { now: () => parseUnixTimestampSeconds(1) }, -1)).toThrow(RangeError);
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

    const clock = { now: () => parseUnixTimestampSeconds(NOW_SECONDS) };

    return {
        service: new AuthorizePlatformOperatorService(
            { verifyOperatorAccessToken: async (token: string) => OPERATOR_TOKENS[token] },
            runtime,
            clock,
            1_000
        ),
        operatorActivityMs: (sessionId: string) =>
            (db.prepare('SELECT last_activity_at_ms FROM operator_sessions WHERE session_id = ?').get(sessionId) as { last_activity_at_ms: number })
                .last_activity_at_ms,
        sql: (statement: string) => void db.exec(statement),
        gate: (principal: AuthenticatedPlatformOperatorPrincipal) =>
            runtime.runInTransaction(transaction => hasActiveOperatorWithFreshProof(transaction, principal, NOW_SECONDS * 1_000, 1_000)),
    };
};

const seed = (writer: SqliteUnitOfWorkAdapter<undefined>): void => {
    const db = writer.connectionForInfrastructure;

    for (const userId of ['operator', 'plain']) {
        db.prepare("INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, 'active', 0, 1, 1)").run(userId);
    }

    db.prepare("INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms) VALUES ('operator', 'active', 1, NULL)").run();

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
