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
import type { AuditEvent } from '../ports/AuditOutboxPort';
import type {
    UserIdentityAuditEventFactoryPort,
    UserIdentityProvisioningAuditInput,
} from '../ports/UserIdentityAuditEventFactoryPort';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { ProvisionUserIdentityService } from './ProvisionUserIdentityService';

const verifiedIdentity = {
    issuer: 'https://idp.example.test/issuer',
    subject: 'opaque-Subject-Case-01',
};

const command = (userId: string, identity = verifiedIdentity) => ({
    userId,
    identity,
    auditContext: {
        origin: 'internal' as const,
        actor: { kind: 'platform-operator' as const, id: 'operator-1' },
        correlationId: 'provisioning-request-1',
    },
});

describe('ProvisionUserIdentityService', () => {
    it('creates an active User and binds the exact external identity atomically with audit/outbox', () => {
        withRuntime((runtime, filename) => {
            const service = createService(runtime);

            expect(service.execute(command('user-1'))).toEqual({
                status: 'completed',
                value: { userId: 'user-1' },
            });
            expect(runtime.runInTransaction(transaction => transaction.identities.findUserStatus('user-1'))).toBe(
                'active'
            );
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.identities.findUserIdByExternalIdentity(verifiedIdentity.issuer, verifiedIdentity.subject)
                )
            ).toBe('user-1');
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.identities.findUserIdByExternalIdentity(
                        verifiedIdentity.issuer,
                        'opaque-subject-case-01'
                    )
                )
            ).toBeUndefined();

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure.prepare('SELECT action, reason_code FROM audit_events').all()
                ).toEqual([{ action: 'user.identity.provisioned', reason_code: 'completed' }]);
                expect(
                    reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM outbox_events').get()
                ).toEqual({ count: 1 });
            } finally {
                reader.close();
            }
        });
    });

    it('durably denies duplicate external identities and User IDs without merging or creating partial rows', () => {
        withRuntime((runtime, filename) => {
            const service = createService(runtime);
            expect(service.execute(command('user-1')).status).toBe('completed');

            expect(service.execute(command('user-2'))).toEqual({
                status: 'denied',
                reasonCode: 'external-identity-already-bound',
                auditPersisted: true,
            });
            expect(
                service.execute(
                    command('user-1', {
                        issuer: verifiedIdentity.issuer,
                        subject: 'a-different-subject',
                    })
                )
            ).toEqual({
                status: 'denied',
                reasonCode: 'user-id-already-exists',
                auditPersisted: true,
            });

            expect(runtime.runInTransaction(transaction => transaction.identities.findUserStatus('user-2'))).toBeUndefined();
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.identities.findUserIdByExternalIdentity(verifiedIdentity.issuer, 'a-different-subject')
                )
            ).toBeUndefined();

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM users').get()).toEqual({
                    count: 1,
                });
                expect(
                    reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM audit_events').get()
                ).toEqual({ count: 3 });
            } finally {
                reader.close();
            }
        });
    });

    it('rolls back User and identity when success audit persistence fails', () => {
        withRuntime((runtime, filename) => {
            const triggerConnection = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                triggerConnection.connectionForInfrastructure.exec(`
                    CREATE TRIGGER reject_user_identity_audit
                    BEFORE INSERT ON audit_events
                    BEGIN
                        SELECT RAISE(FAIL, 'audit store unavailable');
                    END;
                `);
            } finally {
                triggerConnection.close();
            }

            expect(() => createService(runtime).execute(command('user-rollback'))).toThrow('audit store unavailable');
            expect(runtime.runInTransaction(transaction => transaction.identities.findUserStatus('user-rollback'))).toBe(
                undefined
            );
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.identities.findUserIdByExternalIdentity(verifiedIdentity.issuer, verifiedIdentity.subject)
                )
            ).toBeUndefined();
        });
    });
});

const createService = (runtime: SqliteApplicationRuntime): ProvisionUserIdentityService => {
    let eventNumber = 0;
    const auditEvents: UserIdentityAuditEventFactoryPort = {
        userSuspended: () => {
            throw new Error('Status audit factory is not used by this test.');
        },
        userReactivated: () => {
            throw new Error('Status audit factory is not used by this test.');
        },
        userStatusChangeDenied: () => {
            throw new Error('Status audit factory is not used by this test.');
        },
        userIdentityProvisioned: input =>
            buildEvent(`user-identity-event-${++eventNumber}`, 'user.identity.provisioned', 'completed', input),
        userIdentityProvisioningDenied: input =>
            buildEvent(
                `user-identity-event-${++eventNumber}`,
                'user.identity.provision_denied',
                input.reasonCode,
                input as UserIdentityProvisioningAuditInput
            ),
    };

    return new ProvisionUserIdentityService(
        runtime,
        { now: () => parseUnixTimestampSeconds(5_000) },
        auditEvents
    );
};

const buildEvent = (
    eventId: string,
    action: string,
    reasonCode: string,
    input: UserIdentityProvisioningAuditInput
): AuditEvent => ({
    eventId,
    schemaVersion: 1,
    occurredAtMs: input.occurredAtMs,
    action,
    reasonCode,
    origin: input.context.origin,
    ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
    subject: { type: 'user', id: input.userId },
    ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
});

const withRuntime = (run: (runtime: SqliteApplicationRuntime, filename: string) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-provision-user-identity-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);

    try {
        run(runtime, filename);
    } finally {
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
