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
    CustomerMembershipAuditInput,
    MembershipAuditEventFactoryPort,
} from '../ports/MembershipAuditEventFactoryPort';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from '../../adapters/outbound/sqlite/SqliteMigrations';
import { SqliteMigrationRunner } from '../../adapters/outbound/sqlite/SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { CreateCustomerMembershipService } from './CreateCustomerMembershipService';

const command = (userId: string, customerId: string) => ({
    userId,
    customerId,
    auditContext: {
        origin: 'internal' as const,
        actor: { kind: 'platform-operator' as const, id: 'operator-1' },
        correlationId: 'request-1',
    },
});

describe('CreateCustomerMembershipService', () => {
    it('persists an active membership and success audit/outbox atomically, then audits duplicate denial', () => {
        withSeededRuntime((runtime, filename) => {
            const service = createService(runtime);

            expect(service.execute(command('user-active', '1000000001'))).toMatchObject({
                status: 'completed',
                value: { userId: 'user-active', customerId: '1000000001', status: 'active' },
            });
            expect(service.execute(command('user-active', '1000000001'))).toEqual({
                status: 'denied',
                reasonCode: 'membership-already-exists',
                auditPersisted: true,
            });

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT user_id, customer_id, status FROM customer_memberships')
                        .all()
                ).toEqual([{ user_id: 'user-active', customer_id: '1000000001', status: 'active' }]);
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT action, reason_code FROM audit_events ORDER BY event_id')
                        .all()
                ).toEqual([
                    { action: 'membership.customer.created', reason_code: 'completed' },
                    { action: 'membership.customer.creation_denied', reason_code: 'membership-already-exists' },
                ]);
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT count(*) AS count FROM outbox_events')
                        .get()
                ).toEqual({ count: 2 });
            } finally {
                reader.close();
            }
        });
    });

    it('stores a validated display label on the membership without ever copying it into audit or outbox data', () => {
        withSeededRuntime((runtime, filename) => {
            const service = createService(runtime);

            expect(service.execute({ ...command('user-active', '1000000001'), displayLabel: 'Alice Martin' })).toMatchObject({
                status: 'completed',
            });

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                const db = reader.connectionForInfrastructure;

                expect(db.prepare('SELECT display_label FROM customer_memberships').all()).toEqual([
                    { display_label: 'Alice Martin' },
                ]);
                expect(JSON.stringify(db.prepare('SELECT * FROM audit_events').all())).not.toContain('Alice');
                expect(JSON.stringify(db.prepare('SELECT * FROM outbox_events').all())).not.toContain('Alice');
            } finally {
                reader.close();
            }
        });
    });

    it('rejects an invalid display label before any write', () => {
        withSeededRuntime((runtime, filename) => {
            const service = createService(runtime);

            for (const displayLabel of ['', ' Alice', 'Alice\u0000', 'a\nb', 'x'.repeat(101)]) {
                expect(() => service.execute({ ...command('user-active', '1000000001'), displayLabel }), displayLabel).toThrow(TypeError);
            }

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM customer_memberships').get()).toEqual({ count: 0 });
                expect(reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM audit_events').get()).toEqual({ count: 0 });
            } finally {
                reader.close();
            }
        });
    });

    it('denies suspended users and inactive customer projections without creating a membership', () => {
        withSeededRuntime((runtime, filename) => {
            const service = createService(runtime);

            expect(service.execute(command('user-suspended', '1000000001'))).toMatchObject({
                status: 'denied',
                reasonCode: 'user-unavailable',
                auditPersisted: true,
            });
            expect(service.execute(command('user-active', '1000000002'))).toMatchObject({
                status: 'denied',
                reasonCode: 'customer-unavailable',
                auditPersisted: true,
            });

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT count(*) AS count FROM customer_memberships')
                        .get()
                ).toEqual({ count: 0 });
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT count(*) AS count FROM audit_events')
                        .get()
                ).toEqual({ count: 2 });
            } finally {
                reader.close();
            }
        });
    });

    it('does not commit membership state if its required audit write fails', () => {
        withSeededRuntime((runtime, filename) => {
            const triggerConnection = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                triggerConnection.connectionForInfrastructure.exec(`
                    CREATE TRIGGER reject_membership_audit
                    BEFORE INSERT ON audit_events
                    BEGIN
                        SELECT RAISE(FAIL, 'audit store unavailable');
                    END;
                `);
            } finally {
                triggerConnection.close();
            }

            expect(() => createService(runtime).execute(command('user-active', '1000000001'))).toThrow(
                'audit store unavailable'
            );

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT count(*) AS count FROM customer_memberships')
                        .get()
                ).toEqual({ count: 0 });
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT count(*) AS count FROM audit_events')
                        .get()
                ).toEqual({ count: 0 });
            } finally {
                reader.close();
            }
        });
    });
});

const createService = (runtime: SqliteApplicationRuntime): CreateCustomerMembershipService => {
    let eventNumber = 0;
    const auditEvents: MembershipAuditEventFactoryPort = {
        membershipCreated: input =>
            buildEvent(`membership-event-${++eventNumber}`, 'membership.customer.created', 'completed', input),
            membershipDenied: input =>
                buildEvent(
                    `membership-event-${++eventNumber}`,
                    'membership.customer.creation_denied',
                    input.reasonCode,
                    input as CustomerMembershipAuditInput
                ),
        membershipLabelChanged: () => {
            throw new Error('Label audit factory is not used by this test.');
        },
        membershipLabelChangeDenied: () => {
            throw new Error('Label audit factory is not used by this test.');
        },
        membershipSuspended: () => {
            throw new Error('Status audit factory is not used by this test.');
        },
        membershipReactivated: () => {
            throw new Error('Status audit factory is not used by this test.');
        },
        membershipStatusChangeDenied: () => {
            throw new Error('Status audit factory is not used by this test.');
        },
        tenantMembershipCreated: () => {
            throw new Error('Tenant membership audit factory is not used by this test.');
        },
        tenantMembershipDenied: () => {
            throw new Error('Tenant membership audit factory is not used by this test.');
        },
    };

    return new CreateCustomerMembershipService(
        runtime,
        { now: () => parseUnixTimestampSeconds(5_000) },
        auditEvents
    );
};

const buildEvent = (
    eventId: string,
    action: string,
    reasonCode: string,
    input: CustomerMembershipAuditInput
): AuditEvent => ({
    eventId,
    schemaVersion: 1,
    occurredAtMs: input.occurredAtMs,
    action,
    reasonCode,
    origin: input.context.origin,
    ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
    subject: { type: 'customer-membership', id: `${input.userId}:${input.customerId}` },
    scope: { customerId: input.customerId },
    ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
});

const withSeededRuntime = (run: (runtime: SqliteApplicationRuntime, filename: string) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-create-membership-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        const connection = bootstrap.connectionForInfrastructure;

        connection
            .prepare('INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?)')
            .run('user-active', 'active', 1, 1);
        connection
            .prepare('INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?)')
            .run('user-suspended', 'suspended', 1, 1);
        connection
            .prepare(
                'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
            )
            .run('1000000001', 'Customer Alpha', 'active', 1, 1);
        connection
            .prepare(
                'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, ?)'
            )
            .run('1000000002', 'Customer Beta', 'suspended', 1, 1);
    } finally {
        bootstrap.close();
    }

    const runtime = new SqliteApplicationRuntime(filename);

    try {
        run(runtime, filename);
    } finally {
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
