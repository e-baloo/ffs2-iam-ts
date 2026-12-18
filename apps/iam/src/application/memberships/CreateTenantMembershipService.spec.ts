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
    TenantMembershipAuditInput,
} from '../ports/MembershipAuditEventFactoryPort';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from '../../adapters/outbound/sqlite/SqliteMigrations';
import { SqliteMigrationRunner } from '../../adapters/outbound/sqlite/SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { CreateTenantMembershipService } from './CreateTenantMembershipService';

const tenantCommand = (userId: string, customerId: string, tenantId: string) => ({
    userId,
    customerId,
    tenantId,
    auditContext: {
        origin: 'internal' as const,
        actor: { kind: 'platform-operator' as const, id: 'operator-1' },
        correlationId: 'request-tenant-1',
    },
});

describe('CreateTenantMembershipService', () => {
    it('creates an active-context tenant membership and audits a duplicate denial', () => {
        withSeededRuntime((runtime, filename) => {
            const service = createService(runtime);

            expect(service.execute(tenantCommand('user-active', '1000000001', 'paris'))).toMatchObject({
                status: 'completed',
                value: {
                    userId: 'user-active',
                    key: { customerId: '1000000001', tenantId: 'paris' },
                },
            });
            expect(service.execute(tenantCommand('user-active', '1000000001', 'paris'))).toEqual({
                status: 'denied',
                reasonCode: 'tenant-membership-already-exists',
                auditPersisted: true,
            });

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT user_id, customer_id, tenant_id FROM tenant_memberships')
                        .all()
                ).toEqual([{ user_id: 'user-active', customer_id: '1000000001', tenant_id: 'paris' }]);
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT action, reason_code FROM audit_events ORDER BY event_id')
                        .all()
                ).toEqual([
                    { action: 'membership.tenant.created', reason_code: 'completed' },
                    { action: 'membership.tenant.creation_denied', reason_code: 'tenant-membership-already-exists' },
                ]);
                expect(
                    reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM outbox_events').get()
                ).toEqual({ count: 2 });
            } finally {
                reader.close();
            }
        });
    });

    it('denies inactive Users, customers, customer memberships and tenant projections', () => {
        withSeededRuntime((runtime, filename) => {
            const service = createService(runtime);

            expect(service.execute(tenantCommand('user-suspended', '1000000001', 'paris'))).toMatchObject({
                status: 'denied',
                reasonCode: 'user-unavailable',
                auditPersisted: true,
            });
            expect(service.execute(tenantCommand('user-active', '1000000002', 'paris'))).toMatchObject({
                status: 'denied',
                reasonCode: 'customer-unavailable',
                auditPersisted: true,
            });
            expect(service.execute(tenantCommand('user-no-membership', '1000000001', 'paris'))).toMatchObject({
                status: 'denied',
                reasonCode: 'customer-membership-unavailable',
                auditPersisted: true,
            });
            expect(
                service.execute(tenantCommand('user-membership-suspended', '1000000001', 'paris'))
            ).toMatchObject({
                status: 'denied',
                reasonCode: 'customer-membership-unavailable',
                auditPersisted: true,
            });
            expect(service.execute(tenantCommand('user-active', '1000000001', 'lyon'))).toMatchObject({
                status: 'denied',
                reasonCode: 'tenant-unavailable',
                auditPersisted: true,
            });
            expect(service.execute(tenantCommand('user-active', '1000000001', 'missing'))).toMatchObject({
                status: 'denied',
                reasonCode: 'tenant-unavailable',
                auditPersisted: true,
            });

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT count(*) AS count FROM tenant_memberships')
                        .get()
                ).toEqual({ count: 0 });
                expect(
                    reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM audit_events').get()
                ).toEqual({ count: 6 });
            } finally {
                reader.close();
            }
        });
    });

    it('rolls back membership state when success audit fails and keeps typed denials as denials', () => {
        withSeededRuntime((runtime, filename) => {
            const triggerConnection = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                triggerConnection.connectionForInfrastructure.exec(`
                    CREATE TRIGGER reject_tenant_membership_audit
                    BEFORE INSERT ON audit_events
                    BEGIN
                        SELECT RAISE(FAIL, 'audit store unavailable');
                    END;
                `);
            } finally {
                triggerConnection.close();
            }

            const service = createService(runtime);
            expect(() => service.execute(tenantCommand('user-active', '1000000001', 'paris'))).toThrow(
                'audit store unavailable'
            );
            expect(service.execute(tenantCommand('user-no-membership', '1000000001', 'paris'))).toEqual({
                status: 'denied',
                reasonCode: 'customer-membership-unavailable',
                auditPersisted: false,
            });

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT count(*) AS count FROM tenant_memberships')
                        .get()
                ).toEqual({ count: 0 });
            } finally {
                reader.close();
            }
        });
    });
});

const createService = (runtime: SqliteApplicationRuntime): CreateTenantMembershipService => {
    let eventNumber = 0;
    const auditEvents: MembershipAuditEventFactoryPort = {
        membershipCreated: () => {
            throw new Error('Customer membership audit factory is not used by this test.');
        },
        membershipDenied: () => {
            throw new Error('Customer membership audit factory is not used by this test.');
        },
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
        tenantMembershipCreated: input =>
            buildTenantEvent(
                `tenant-membership-event-${++eventNumber}`,
                'membership.tenant.created',
                'completed',
                input
            ),
        tenantMembershipDenied: input =>
            buildTenantEvent(
                `tenant-membership-event-${++eventNumber}`,
                'membership.tenant.creation_denied',
                input.reasonCode,
                input as TenantMembershipAuditInput
            ),
    };

    return new CreateTenantMembershipService(runtime, { now: () => parseUnixTimestampSeconds(5_000) }, auditEvents);
};

const buildTenantEvent = (
    eventId: string,
    action: string,
    reasonCode: string,
    input: TenantMembershipAuditInput
): AuditEvent => ({
    eventId,
    schemaVersion: 1,
    occurredAtMs: input.occurredAtMs,
    action,
    reasonCode,
    origin: input.context.origin,
    ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
    subject: {
        type: 'tenant-membership',
        id: `${input.userId}:${input.customerId}:${input.tenantId}`,
    },
    scope: { customerId: input.customerId, tenantId: input.tenantId },
    ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
});

const withSeededRuntime = (run: (runtime: SqliteApplicationRuntime, filename: string) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-create-tenant-membership-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        const connection = bootstrap.connectionForInfrastructure;

        connection.exec(`
            INSERT INTO users (user_id, status, created_at_ms, updated_at_ms)
            VALUES ('user-active', 'active', 1, 1);
            INSERT INTO users (user_id, status, created_at_ms, updated_at_ms)
            VALUES ('user-suspended', 'suspended', 1, 1);
            INSERT INTO users (user_id, status, created_at_ms, updated_at_ms)
            VALUES ('user-no-membership', 'active', 1, 1);
            INSERT INTO users (user_id, status, created_at_ms, updated_at_ms)
            VALUES ('user-membership-suspended', 'active', 1, 1);
            INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
            VALUES ('1000000001', 'Customer Alpha', 'active', 1, 1);
            INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
            VALUES ('1000000002', 'Customer Beta', 'suspended', 1, 1);
            INSERT INTO tenant_refs (customer_id, tenant_id, label, status, source_revision, updated_at_ms)
            VALUES ('1000000001', 'paris', 'Paris', 'active', 1, 1);
            INSERT INTO tenant_refs (customer_id, tenant_id, label, status, source_revision, updated_at_ms)
            VALUES ('1000000001', 'lyon', 'Lyon', 'suspended', 1, 1);
            INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms)
            VALUES ('user-active', '1000000001', 'active', 1, 1);
            INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms)
            VALUES ('user-membership-suspended', '1000000001', 'suspended', 1, 1);
        `);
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
