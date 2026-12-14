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
import type { ExternalIdentityReference } from '../../../application/ports/IamTransactionPort';
import { SqliteApplicationRuntime } from './SqliteApplicationRuntime';

const externalIdentity: ExternalIdentityReference = {
    issuer: 'https://idp.example.test/issuer',
    subject: 'subject-exact-case-01',
    userId: 'user-1',
};

describe('SQLite User identity repository', () => {
    it('persists a User and exact external identity together with audit/outbox evidence', () => {
        withRuntime(runtime => {
            runtime.runInTransaction(transaction => {
                transaction.identities.createUser('user-1', 'active', 1_000);
                transaction.identities.bindExternalIdentity(externalIdentity, 1_000);
                transaction.auditOutbox.append(userCreatedEvent('user-created-1'));
            });

            expect(readUserStatus(runtime, 'user-1')).toBe('active');
            expect(readUserSecurityEpoch(runtime, 'user-1')).toBe(0);
            expect(
                readExternalUserId(runtime, externalIdentity.issuer, externalIdentity.subject)
            ).toBe('user-1');
            expect(
                readExternalUserId(runtime, externalIdentity.issuer, 'subject-exact-case-01 ')
            ).toBeUndefined();
        });
    });

    it('uses the schema uniqueness constraints for exact external identity and one identity per User', () => {
        withRuntime(runtime => {
            runtime.runInTransaction(transaction => {
                transaction.identities.createUser('user-1', 'active', 1_000);
                transaction.identities.bindExternalIdentity(externalIdentity, 1_000);
            });

            expect(() =>
                runtime.runInTransaction(transaction => {
                    transaction.identities.createUser('user-2', 'active', 2_000);
                    transaction.identities.bindExternalIdentity(
                        { ...externalIdentity, userId: 'user-2' },
                        2_000
                    );
                })
            ).toThrow();

            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.identities.bindExternalIdentity(
                        { ...externalIdentity, issuer: 'https://another-idp.example.test' },
                        3_000
                    )
                )
            ).toThrow();

            expect(readUserStatus(runtime, 'user-2')).toBeUndefined();
            expect(readUserSecurityEpoch(runtime, 'user-2')).toBeUndefined();
            expect(
                readExternalUserId(runtime, externalIdentity.issuer, externalIdentity.subject)
            ).toBe('user-1');
        });
    });

    it('rolls back User and identity writes when the required audit append fails', () => {
        withRuntime(runtime => {
            runtime.runInTransaction(transaction =>
                transaction.auditOutbox.append(userCreatedEvent('duplicate-audit-id'))
            );

            expect(() =>
                runtime.runInTransaction(transaction => {
                    transaction.identities.createUser('user-rollback', 'active', 2_000);
                    transaction.identities.bindExternalIdentity(
                        {
                            issuer: 'https://idp.example.test/issuer',
                            subject: 'subject-rollback',
                            userId: 'user-rollback',
                        },
                        2_000
                    );
                    transaction.auditOutbox.append(userCreatedEvent('duplicate-audit-id'));
                })
            ).toThrow();

            expect(readUserStatus(runtime, 'user-rollback')).toBeUndefined();
            expect(
                readExternalUserId(runtime, 'https://idp.example.test/issuer', 'subject-rollback')
            ).toBeUndefined();
        });
    });

    it('rejects invalid timestamps and empty external identity components', () => {
        withRuntime(runtime => {
            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.identities.createUser('user-invalid-time', 'active', Number.NaN)
                )
            ).toThrow('Identity timestamp is invalid.');

            expect(() =>
                runtime.runInTransaction(transaction =>
                    transaction.identities.bindExternalIdentity(
                        { issuer: '', subject: 'subject', userId: 'user-1' },
                        1_000
                    )
                )
            ).toThrow('External identity reference is invalid.');

            expect(readUserStatus(runtime, 'user-invalid-time')).toBeUndefined();
        });
    });
});

const readUserStatus = (runtime: SqliteApplicationRuntime, userId: string) =>
    runtime.runInTransaction(transaction => transaction.identities.findUserStatus(userId));

const readUserSecurityEpoch = (runtime: SqliteApplicationRuntime, userId: string) =>
    runtime.runInTransaction(transaction => transaction.identities.findUserSecurityEpoch(userId));

const readExternalUserId = (runtime: SqliteApplicationRuntime, issuer: string, subject: string) =>
    runtime.runInTransaction(transaction =>
        transaction.identities.findUserIdByExternalIdentity(issuer, subject)
    );

const userCreatedEvent = (eventId: string) => ({
    eventId,
    schemaVersion: 1,
    occurredAtMs: 1_000,
    action: 'user.identity.provisioned',
    reasonCode: 'completed',
    origin: 'internal',
    subject: { type: 'user', id: 'user-1' },
});

const withRuntime = (run: (runtime: SqliteApplicationRuntime) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-user-identity-'));
    const runtime = new SqliteApplicationRuntime(join(directory, 'iam.sqlite'));

    try {
        run(runtime);
    } finally {
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
