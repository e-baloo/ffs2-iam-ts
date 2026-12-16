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
import { CatalogMembershipAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogMembershipAuditEventFactoryAdapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from '../../adapters/outbound/sqlite/SqliteMigrations';
import { SqliteMigrationRunner } from '../../adapters/outbound/sqlite/SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseUuidV7 } from '../../types/UuidV7';
import { SetMembershipDisplayLabelService } from './SetMembershipDisplayLabelService';

const ALPHA = '1000000001';
const BETA = '1000000002';

const command = (label: string | null, overrides: Partial<{ customerId: string; userId: string }> = {}) => ({
    customerId: ALPHA,
    userId: 'user-a',
    label,
    auditContext: { origin: 'http' as const, actor: { kind: 'user' as const, id: 'admin-1' } },
    ...overrides,
});

describe('SetMembershipDisplayLabelService', () => {
    it('sets, replaces and clears the label, auditing each change atomically without ever storing the value', () => {
        withDatabase((service, db) => {
            expect(service.execute(command('Alice Martin'))).toEqual({ status: 'completed', value: 'changed' });
            expect(labelOf(db, ALPHA)).toBe('Alice Martin');
            expect(service.execute(command('Alice Durand'))).toEqual({ status: 'completed', value: 'changed' });
            expect(service.execute(command(null))).toEqual({ status: 'completed', value: 'changed' });
            expect(labelOf(db, ALPHA)).toBeNull();

            const events = db.prepare('SELECT action, reason_code, actor_id, subject_id, customer_id FROM audit_events ORDER BY rowid').all();

            expect(events).toEqual(
                Array.from({ length: 3 }, () => ({
                    action: 'membership.customer.label_changed',
                    reason_code: 'completed',
                    actor_id: 'admin-1',
                    subject_id: `user-a:${ALPHA}`,
                    customer_id: ALPHA,
                }))
            );

            const stored = JSON.stringify([db.prepare('SELECT * FROM audit_events').all(), db.prepare('SELECT * FROM outbox_events').all()]);

            expect(stored).not.toMatch(/Alice/);
            expect(db.prepare('SELECT count(*) AS n FROM outbox_events').get()).toEqual({ n: 3 });
        });
    });

    it('is a silent no-op, with no write and no event, when the label is already that value', () => {
        withDatabase((service, db) => {
            expect(service.execute(command('Alice Martin'))).toMatchObject({ value: 'changed' });
            expect(service.execute(command('Alice Martin'))).toEqual({ status: 'completed', value: 'unchanged' });
            // A decomposed spelling normalizes to the stored NFC form and is also unchanged.
            expect(service.execute(command('Zoe\u0308'))).toMatchObject({ value: 'changed' });
            expect(service.execute(command('Zo\u00eb'))).toMatchObject({ value: 'unchanged' });
            expect(db.prepare('SELECT count(*) AS n FROM audit_events').get()).toEqual({ n: 2 });

            // Clearing an already-clear label is also a no-op.
            expect(service.execute(command(null, { userId: 'user-b' }))).toEqual({ status: 'completed', value: 'unchanged' });
            expect(db.prepare('SELECT count(*) AS n FROM audit_events').get()).toEqual({ n: 2 });
        });
    });

    it('changes only the targeted customer\'s membership, never the same User\'s membership elsewhere', () => {
        withDatabase((service, db) => {
            service.execute(command('Alice Martin'));
            service.execute(command('Alice chez Beta', { customerId: BETA }));

            expect(labelOf(db, ALPHA)).toBe('Alice Martin');
            expect(labelOf(db, BETA)).toBe('Alice chez Beta');
        });
    });

    it('denies a User who is not a member of the customer, audited and unchanged, as for an unknown User', () => {
        withDatabase((service, db) => {
            for (const userId of ['user-b-only-in-beta', 'does-not-exist']) {
                expect(service.execute(command('Nope', { userId }))).toEqual({
                    status: 'denied',
                    reasonCode: 'membership-not-found',
                    auditPersisted: true,
                });
            }

            expect(labelOf(db, BETA, 'user-b-only-in-beta')).toBeNull();
            expect(db.prepare('SELECT action, reason_code FROM audit_events').all()).toEqual([
                { action: 'membership.customer.label_change_denied', reason_code: 'membership-not-found' },
                { action: 'membership.customer.label_change_denied', reason_code: 'membership-not-found' },
            ]);
            expect(JSON.stringify(db.prepare('SELECT * FROM audit_events').all())).not.toContain('Nope');
        });
    });

    it('throws before any write or audit for an invalid label, user or customer', () => {
        withDatabase((service, db) => {
            for (const label of ['', ' padded', 'bad\u0000', 'x'.repeat(101), 5 as unknown as string]) {
                expect(() => service.execute(command(label)), String(label)).toThrow(TypeError);
            }

            expect(() => service.execute(command('Ok', { userId: '' }))).toThrow(TypeError);
            expect(() => service.execute(command('Ok', { customerId: 'nope' }))).toThrow();
            expect(labelOf(db, ALPHA)).toBeNull();
            expect(db.prepare('SELECT count(*) AS n FROM audit_events').get()).toEqual({ n: 0 });
        });
    });
});

type Db = SqliteUnitOfWorkAdapter<undefined>['connectionForInfrastructure'];

const labelOf = (db: Db, customerId: string, userId = 'user-a'): string | null =>
    (
        db
            .prepare('SELECT display_label FROM customer_memberships WHERE user_id = ? AND customer_id = ?')
            .get(userId, customerId) as { display_label: string | null }
    ).display_label;

const withDatabase = (run: (service: SetMembershipDisplayLabelService, db: Db) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-membership-label-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        const db = bootstrap.connectionForInfrastructure;

        for (const id of ['user-a', 'user-b', 'user-b-only-in-beta']) {
            db.prepare('INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, 1, 1)').run(id, 'active');
        }

        for (const id of [ALPHA, BETA]) {
            db.prepare("INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, 'C', 'active', 1, 1)").run(id);
        }

        const membership = db.prepare("INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, 'active', 1, 1)");
        membership.run('user-a', ALPHA);
        membership.run('user-a', BETA);
        membership.run('user-b', ALPHA);
        membership.run('user-b-only-in-beta', BETA);
    } finally {
        bootstrap.close();
    }

    const runtime = new SqliteApplicationRuntime(filename);
    const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);
    let counter = 0;
    const uuidV7 = { generate: () => parseUuidV7(`018f47a2-7b3c-7def-8abc-${(++counter).toString(16).padStart(12, '0')}`) };

    try {
        run(
            new SetMembershipDisplayLabelService(
                runtime,
                { now: () => parseUnixTimestampSeconds(5_000) },
                new CatalogMembershipAuditEventFactoryAdapter(uuidV7)
            ),
            reader.connectionForInfrastructure
        );
    } finally {
        reader.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
