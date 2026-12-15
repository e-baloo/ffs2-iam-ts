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

import Database from 'better-sqlite3';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { CatalogPlatformOperatorBootstrapAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogPlatformOperatorBootstrapAuditEventFactoryAdapter';
import { CatalogUserIdentityAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogUserIdentityAuditEventFactoryAdapter';
import { NodeUuidV7Adapter } from '../../adapters/outbound/crypto/NodeUuidV7Adapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import type { ClockPort } from '../ports/ClockPort';
import type { VerifiedAuthenticationEvidence } from '../authentication/AuthenticationEvidencePort';
import { BootstrapFirstPlatformOperatorService } from './BootstrapFirstPlatformOperatorService';

const NOW_SECONDS = 100_000;
const NOW_MS = NOW_SECONDS * 1_000;
const verifiedEvidence: VerifiedAuthenticationEvidence = Object.freeze({
    issuer: 'https://keycloak.example.test/oidc',
    subject: 'verified-subject-for-bootstrap-test',
    proof: Object.freeze({
        version: 1,
        method: 'webauthn',
        uv: true,
        authenticated_at_ms: NOW_MS,
    }),
    timestampPrecisionMs: 1_000,
});

const clock: ClockPort = { now: () => parseUnixTimestampSeconds(NOW_SECONDS) };
const uuidV7 = new NodeUuidV7Adapter();
const temporaryDirectories: string[] = [];

afterEach(() => {
    for (const directory of temporaryDirectories.splice(0)) {
        rmSync(directory, { recursive: true, force: true });
    }
});

describe('BootstrapFirstPlatformOperatorService', () => {
    it('atomically provisions the verified identity, one platform binding and both approved audit events', () => {
        withRuntime((runtime, filename) => {
            const result = createService(runtime).execute({ verifiedAuthenticationEvidence: verifiedEvidence });

            expect(result.status).toBe('completed');

            if (result.status !== 'completed') {
                return;
            }

            const { userId } = result.value;
            expect(runtime.runInTransaction(transaction => transaction.identities.findUserStatus(userId))).toBe('active');
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.identities.findUserIdByExternalIdentity(
                        verifiedEvidence.issuer,
                        verifiedEvidence.subject
                    )
                )
            ).toBe(userId);
            expect(
                runtime.runInTransaction(transaction => transaction.platformOperators.findPlatformOperatorStatus(userId))
            ).toBe('active');

            const db = new Database(filename, { readonly: true });

            try {
                const events = db
                    .prepare(
                        `SELECT action, reason_code, origin, actor_kind, actor_id, subject_type, subject_id, platform_scope
                         FROM audit_events ORDER BY rowid`
                    )
                    .all() as ReadonlyArray<{
                    action: string;
                    reason_code: string;
                    origin: string;
                    actor_kind: string;
                    actor_id: string;
                    subject_type: string | null;
                    subject_id: string | null;
                    platform_scope: number;
                }>;

                expect(events.map(event => event.action)).toEqual([
                    'user.identity.provisioned',
                    'iam.bootstrap.operator_created',
                    'iam.bootstrap.operator_role_assigned',
                ]);
                expect(events.slice(1)).toEqual([
                    expect.objectContaining({
                        reason_code: 'completed',
                        origin: 'local-bootstrap',
                        actor_kind: 'system',
                        actor_id: 'iam-bootstrap',
                        subject_type: 'user',
                        subject_id: userId,
                        platform_scope: 1,
                    }),
                    expect.objectContaining({
                        reason_code: 'completed',
                        origin: 'local-bootstrap',
                        actor_kind: 'system',
                        actor_id: 'iam-bootstrap',
                        subject_type: 'user',
                        subject_id: userId,
                        platform_scope: 1,
                    }),
                ]);

                const outboxPayloads = db
                    .prepare("SELECT payload_json FROM outbox_events WHERE event_id IN (SELECT event_id FROM audit_events WHERE action LIKE 'iam.bootstrap.%')")
                    .all() as ReadonlyArray<{ payload_json: string }>;
                expect(outboxPayloads.map(({ payload_json }) => JSON.parse(payload_json).scope)).toEqual([
                    { kind: 'platform' },
                    { kind: 'platform' },
                ]);
            } finally {
                db.close();
            }
        });
    });

    it('cannot replay bootstrap after the initial operator binding has been revoked', () => {
        withRuntime((runtime, filename) => {
            const service = createService(runtime);
            const first = service.execute({ verifiedAuthenticationEvidence: verifiedEvidence });
            expect(first.status).toBe('completed');

            if (first.status !== 'completed') {
                return;
            }

            const connection = new Database(filename);

            try {
                connection
                    .prepare(
                        "UPDATE platform_operator_bindings SET status = 'revoked', revoked_at_ms = ? WHERE user_id = ?"
                    )
                    .run(NOW_MS, first.value.userId);
            } finally {
                connection.close();
            }

            const replay = service.execute({ verifiedAuthenticationEvidence: verifiedEvidence });
            expect(replay).toEqual({
                status: 'denied',
                reasonCode: 'bootstrap-already-completed',
                auditPersisted: true,
            });
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.platformOperators.findPlatformOperatorStatus(first.value.userId)
                )
            ).toBe('revoked');

            const db = new Database(filename, { readonly: true });

            try {
                expect(
                    db
                        .prepare(
                            "SELECT count(*) AS count FROM audit_events WHERE action = 'iam.bootstrap.operator_created'"
                        )
                        .get()
                ).toEqual({ count: 1 });
                expect(
                    db
                        .prepare(
                            "SELECT reason_code FROM audit_events WHERE action = 'iam.bootstrap.operator_creation_denied'"
                        )
                        .get()
                ).toEqual({ reason_code: 'bootstrap-already-completed' });
            } finally {
                db.close();
            }
        });
    });

    it('does not bootstrap a second operator when an operator binding already exists without the marker', () => {
        withRuntime((runtime, filename) => {
            const connection = new Database(filename);

            try {
                connection.exec(`
                    INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms)
                    VALUES ('preexisting-operator', 'active', 0, ${NOW_MS}, ${NOW_MS});
                    INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms)
                    VALUES ('preexisting-operator', 'active', ${NOW_MS}, NULL);
                `);
            } finally {
                connection.close();
            }

            const result = createService(runtime).execute({
                verifiedAuthenticationEvidence: verifiedEvidence,
            });
            expect(result).toEqual({
                status: 'denied',
                reasonCode: 'bootstrap-already-completed',
                auditPersisted: true,
            });
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.identities.findUserIdByExternalIdentity(
                        verifiedEvidence.issuer,
                        verifiedEvidence.subject
                    )
                )
            ).toBeUndefined();
        });
    });

    it('denies stale authentication evidence before creating an identity or an operator binding', () => {
        withRuntime(runtime => {
            const staleEvidence = {
                ...verifiedEvidence,
                proof: { ...verifiedEvidence.proof, authenticated_at_ms: NOW_MS - 300_000 },
            };
            const result = createService(runtime).execute({
                verifiedAuthenticationEvidence: staleEvidence,
            });

            expect(result).toEqual({
                status: 'denied',
                reasonCode: 'bootstrap-prerequisite-unavailable',
                auditPersisted: true,
            });
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.identities.findUserIdByExternalIdentity(
                        verifiedEvidence.issuer,
                        verifiedEvidence.subject
                    )
                )
            ).toBeUndefined();
        });
    });

    it('rechecks proof freshness immediately before bootstrap mutations', () => {
        withRuntime(runtime => {
            let clockReads = 0;
            const advancingClock: ClockPort = {
                now: () => parseUnixTimestampSeconds(NOW_SECONDS + (clockReads++ === 0 ? 0 : 1)),
            };
            const proofAtLastFreshSecond = {
                ...verifiedEvidence,
                proof: { ...verifiedEvidence.proof, authenticated_at_ms: NOW_MS - 299_000 },
            };

            const result = createService(runtime, advancingClock).execute({
                verifiedAuthenticationEvidence: proofAtLastFreshSecond,
            });

            expect(result).toEqual({
                status: 'denied',
                reasonCode: 'bootstrap-prerequisite-unavailable',
                auditPersisted: true,
            });
            expect(clockReads).toBe(2);
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.identities.findUserIdByExternalIdentity(
                        verifiedEvidence.issuer,
                        verifiedEvidence.subject
                    )
                )
            ).toBeUndefined();
            expect(
                runtime.runInTransaction(transaction => transaction.platformOperators.findBootstrapCompletion())
            ).toBeUndefined();
        });
    });

    it('rolls back identity, binding and earlier events if any required success audit write fails', () => {
        withRuntime((runtime, filename) => {
            const connection = new Database(filename);

            try {
                connection.exec(`
                    CREATE TRIGGER reject_bootstrap_role_audit
                    BEFORE INSERT ON audit_events
                    WHEN NEW.action = 'iam.bootstrap.operator_role_assigned'
                    BEGIN
                        SELECT RAISE(ABORT, 'forced bootstrap audit failure');
                    END;
                `);
            } finally {
                connection.close();
            }

            expect(() => createService(runtime).execute({ verifiedAuthenticationEvidence: verifiedEvidence })).toThrow(
                'forced bootstrap audit failure'
            );
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.identities.findUserIdByExternalIdentity(
                        verifiedEvidence.issuer,
                        verifiedEvidence.subject
                    )
                )
            ).toBeUndefined();

            const db = new Database(filename, { readonly: true });

            try {
                expect(db.prepare('SELECT count(*) AS count FROM users').get()).toEqual({ count: 0 });
                expect(db.prepare('SELECT count(*) AS count FROM platform_operator_bindings').get()).toEqual({
                    count: 0,
                });
                expect(db.prepare('SELECT count(*) AS count FROM iam_bootstrap_state').get()).toEqual({ count: 0 });
                expect(db.prepare('SELECT count(*) AS count FROM audit_events').get()).toEqual({ count: 0 });
                expect(db.prepare('SELECT count(*) AS count FROM outbox_events').get()).toEqual({ count: 0 });
            } finally {
                db.close();
            }
        });
    });
});

const createService = (
    runtime: SqliteApplicationRuntime,
    clockPort: ClockPort = clock
): BootstrapFirstPlatformOperatorService =>
    new BootstrapFirstPlatformOperatorService(
        runtime,
        clockPort,
        uuidV7,
        new CatalogUserIdentityAuditEventFactoryAdapter(uuidV7),
        new CatalogPlatformOperatorBootstrapAuditEventFactoryAdapter(uuidV7),
        0
    );

const withRuntime = (run: (runtime: SqliteApplicationRuntime, filename: string) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-platform-operator-bootstrap-'));
    temporaryDirectories.push(directory);
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);

    try {
        run(runtime, filename);
    } finally {
        runtime.onApplicationShutdown();
    }
};
