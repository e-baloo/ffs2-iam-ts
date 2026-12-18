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
import { afterEach, describe, expect, it } from 'vitest';
import { CatalogMembershipAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogMembershipAuditEventFactoryAdapter';
import { CatalogUserIdentityAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogUserIdentityAuditEventFactoryAdapter';
import { NodeUuidV7Adapter } from '../../adapters/outbound/crypto/NodeUuidV7Adapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import { CreateCustomerMembershipByOperatorService } from '../memberships/CreateCustomerMembershipByOperatorService';
import { CreateTenantMembershipByOperatorService } from '../memberships/CreateTenantMembershipByOperatorService';
import { ProvisionUserByOperatorService } from './ProvisionUserByOperatorService';

const CUSTOMER_ID = '1000000001';
const OTHER_CUSTOMER_ID = '1000000002';
const TENANT_ID = 'paris';
const ISSUER = 'https://issuer.example.test/realm';
const OPERATOR_ID = 'operator-1';
const OPERATOR_SESSION_ID = '018f47a2-7b3c-7def-8abc-00000000b001';
const MEMBER_ID = '018f47a2-7b3c-7def-8abc-00000000c001';
const NOW_MS = 5_000_000;
const operatorWith = (authenticatedAtMs: number, userId = OPERATOR_ID) =>
    Object.freeze({
        userId,
        sessionId: parseUuidV7(OPERATOR_SESSION_ID),
        customerId: parseCustomerId(CUSTOMER_ID),
        userSecurityEpoch: 0,
        accessTokenExpiresAtMs: 5_500_000,
        sessionVersion: 0,
        authenticationConnectionId: 'test-connection',
        authenticationEvidence: Object.freeze({
            proof: Object.freeze({ version: 1, method: 'webauthn', uv: true, authenticated_at_ms: authenticatedAtMs }),
            timestampPrecisionMs: 1_000,
        }),
    });
// Authenticated 100 000 ms before the fixed clock: strictly fresher than PT5M.
const operator = operatorWith(NOW_MS - 100_000);
const staleOperator = operatorWith(NOW_MS - 400_000);

const temporaryDirectories: string[] = [];

afterEach(() => {
    for (const directory of temporaryDirectories.splice(0)) {
        rmSync(directory, { recursive: true, force: true });
    }
});

describe('operator provisioning services (ADR-086)', () => {
    it('creates an active User with its exact identity, a generated UUIDv7 and one redacted audit event', () => {
        withRuntime((runtime, filename) => {
            seed(filename);

            const result = services(runtime).users.execute({
                issuer: ISSUER,
                subject: 'subject-alice',
                authenticatedOperator: operator,
                origin: 'http',
            });

            expect(result.status).toBe('completed');

            if (result.status !== 'completed') {
                throw new Error('Expected the User to be created.');
            }

            const { userId } = result.value;

            expect(parseUuidV7(userId)).toBe(userId);
            expect(runtime.runInTransaction(transaction => transaction.identities.findUserStatus(userId))).toBe('active');
            expect(
                runtime.runInTransaction(transaction => transaction.identities.findUserIdByExternalIdentity(ISSUER, 'subject-alice'))
            ).toBe(userId);

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT action, reason_code, subject_type, subject_id, actor_kind, actor_id, origin FROM audit_events')
                        .all()
                ).toEqual([
                    {
                        action: 'user.identity.provisioned',
                        reason_code: 'completed',
                        subject_type: 'user',
                        subject_id: userId,
                        actor_kind: 'platform-operator',
                        actor_id: OPERATOR_ID,
                        origin: 'http',
                    },
                ]);
                const payloads = JSON.stringify(
                    reader.connectionForInfrastructure.prepare('SELECT payload_json FROM outbox_events').all()
                );

                expect(payloads).not.toMatch(/issuer\.example|subject-alice/);
            } finally {
                reader.close();
            }
        });
    });

    it('refuses an untrusted issuer, an invalid subject and a duplicate identity, auditing each refusal', () => {
        withRuntime((runtime, filename) => {
            seed(filename);
            const { users } = services(runtime);
            const create = (issuer: string, subject: string) =>
                users.execute({ issuer, subject, authenticatedOperator: operator });

            expect(create(ISSUER, 'subject-alice').status).toBe('completed');
            expect(create(ISSUER, 'subject-alice')).toEqual({
                status: 'denied',
                reasonCode: 'external-identity-already-bound',
                auditPersisted: true,
            });

            for (const [issuer, subject] of [
                ['https://other.example.test/realm', 'subject-bob'],
                [`${ISSUER}/`, 'subject-bob'],
                ['', 'subject-bob'],
                [ISSUER, ''],
                [ISSUER, ' subject-bob'],
                [ISSUER, 'subject\0bob'],
                [ISSUER, 'x'.repeat(256)],
            ] as const) {
                expect(create(issuer, subject), JSON.stringify([issuer, subject])).toEqual({
                    status: 'denied',
                    reasonCode: 'invalid-command',
                    auditPersisted: true,
                });
            }

            expect(runtime.runInTransaction(transaction => transaction.identities.findUserIdByExternalIdentity(ISSUER, 'subject-bob'))).toBe(
                undefined
            );
            expect(auditRows(filename).map(row => [row.action, row.reason_code])).toEqual([
                ['user.identity.provisioned', 'completed'],
                ['user.identity.provision_denied', 'external-identity-already-bound'],
                ...Array.from({ length: 7 }, () => ['user.identity.provision_denied', 'invalid-command']),
            ]);
        });
    });

    it('refuses every caller that is not an active operator with fresh proof, without naming a target', () => {
        withRuntime((runtime, filename) => {
            seed(filename);
            const { users, customerMemberships, tenantMemberships } = services(runtime);
            const callers = [undefined, { userId: 'forged' }, operatorWith(NOW_MS - 100_000, 'ghost'), staleOperator];

            for (const authenticatedOperator of callers) {
                expect(users.execute({ issuer: ISSUER, subject: 'subject-eve', authenticatedOperator })).toEqual({
                    status: 'denied',
                    reasonCode: 'actor-not-authorized',
                    auditPersisted: true,
                });
                expect(
                    customerMemberships.execute({ userId: MEMBER_ID, customerId: CUSTOMER_ID, authenticatedOperator })
                ).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
                expect(
                    tenantMemberships.execute({
                        userId: MEMBER_ID,
                        customerId: CUSTOMER_ID,
                        tenantId: TENANT_ID,
                        authenticatedOperator,
                    })
                ).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
            }

            expect(runtime.runInTransaction(transaction => transaction.identities.findUserIdByExternalIdentity(ISSUER, 'subject-eve'))).toBe(
                undefined
            );

            const rows = auditRows(filename);

            expect(rows).toHaveLength(12);
            expect(new Set(rows.map(row => row.reason_code))).toEqual(new Set(['actor-not-authorized']));
            expect(rows.every(row => row.subject_id === null && row.customer_id === null && row.tenant_id === null)).toBe(true);
            // `forged` and `undefined` leave no actor, `ghost` is a plain user, and the stale proof is a real operator.
            expect(rows.slice(0, 6).map(row => row.actor_kind)).toEqual([null, null, null, null, null, null]);
            expect(rows.slice(6, 9).map(row => row.actor_kind)).toEqual(['user', 'user', 'user']);
            expect(rows.slice(9).map(row => row.actor_kind)).toEqual(['platform-operator', 'platform-operator', 'platform-operator']);
        });
    });

    it('gives an active User a customer membership, with an optional label that is never audited', () => {
        withRuntime((runtime, filename) => {
            seed(filename);
            const { customerMemberships } = services(runtime);

            expect(
                customerMemberships.execute({
                    userId: MEMBER_ID,
                    customerId: CUSTOMER_ID,
                    displayLabel: 'Alice Martin',
                    authenticatedOperator: operator,
                    origin: 'http',
                })
            ).toEqual({ status: 'completed', value: { userId: MEMBER_ID, customerId: CUSTOMER_ID } });
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.memberships.findCustomerMembership(MEMBER_ID, parseCustomerId(CUSTOMER_ID))
                )
            ).toMatchObject({ status: 'active' });

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure
                        .prepare('SELECT display_label FROM customer_memberships WHERE user_id = ? AND customer_id = ?')
                        .get(MEMBER_ID, CUSTOMER_ID)
                ).toEqual({ display_label: 'Alice Martin' });
            } finally {
                reader.close();
            }

            expect(auditRows(filename)).toEqual([
                expect.objectContaining({
                    action: 'membership.customer.created',
                    reason_code: 'completed',
                    subject_id: `${MEMBER_ID}:${CUSTOMER_ID}`,
                    customer_id: CUSTOMER_ID,
                    actor_kind: 'platform-operator',
                    origin: 'http',
                }),
            ]);
            expect(JSON.stringify(auditRows(filename))).not.toContain('Alice');
        });
    });

    it('names the attempted membership in a refusal once the actor is authorized, and refuses an invalid label first', () => {
        withRuntime((runtime, filename) => {
            seed(filename);
            const { customerMemberships } = services(runtime);
            const create = (userId: string, customerId: string, displayLabel?: string) =>
                customerMemberships.execute({
                    userId,
                    customerId,
                    ...(displayLabel === undefined ? {} : { displayLabel }),
                    authenticatedOperator: operator,
                });
            const unknownUser = '018f47a2-7b3c-7def-8abc-00000000c099';

            expect(create(unknownUser, CUSTOMER_ID)).toMatchObject({ reasonCode: 'user-unavailable' });
            expect(create(MEMBER_ID, '1000000099')).toMatchObject({ reasonCode: 'customer-unavailable' });
            expect(create(MEMBER_ID, CUSTOMER_ID).status).toBe('completed');
            expect(create(MEMBER_ID, CUSTOMER_ID)).toMatchObject({ reasonCode: 'membership-already-exists' });
            expect(create(MEMBER_ID, OTHER_CUSTOMER_ID, '  padded  ')).toMatchObject({ reasonCode: 'invalid-command' });
            expect(create('not-a-uuid', CUSTOMER_ID)).toMatchObject({ reasonCode: 'invalid-command' });
            expect(create(MEMBER_ID, 'not-a-customer')).toMatchObject({ reasonCode: 'invalid-command' });

            const rows = auditRows(filename);

            expect(rows.map(row => [row.action, row.reason_code, row.subject_id])).toEqual([
                ['membership.customer.creation_denied', 'user-unavailable', `${unknownUser}:${CUSTOMER_ID}`],
                ['membership.customer.creation_denied', 'customer-unavailable', `${MEMBER_ID}:1000000099`],
                ['membership.customer.created', 'completed', `${MEMBER_ID}:${CUSTOMER_ID}`],
                ['membership.customer.creation_denied', 'membership-already-exists', `${MEMBER_ID}:${CUSTOMER_ID}`],
                ['membership.customer.creation_denied', 'invalid-command', null],
                ['membership.customer.creation_denied', 'invalid-command', null],
                ['membership.customer.creation_denied', 'invalid-command', null],
            ]);
        });
    });

    it('gives a customer member a tenant membership only inside an active tenant of that customer', () => {
        withRuntime((runtime, filename) => {
            seed(filename);
            const { customerMemberships, tenantMemberships } = services(runtime);
            const create = (customerId: string, tenantId: string) =>
                tenantMemberships.execute({ userId: MEMBER_ID, customerId, tenantId, authenticatedOperator: operator, origin: 'http' });

            expect(create(CUSTOMER_ID, TENANT_ID)).toMatchObject({ reasonCode: 'customer-membership-unavailable' });
            expect(
                customerMemberships.execute({ userId: MEMBER_ID, customerId: CUSTOMER_ID, authenticatedOperator: operator }).status
            ).toBe('completed');
            expect(create(CUSTOMER_ID, 'unknown')).toMatchObject({ reasonCode: 'tenant-unavailable' });
            expect(create('1000000099', TENANT_ID)).toMatchObject({ reasonCode: 'customer-unavailable' });
            expect(create(CUSTOMER_ID, TENANT_ID)).toEqual({
                status: 'completed',
                value: { userId: MEMBER_ID, customerId: CUSTOMER_ID, tenantId: TENANT_ID },
            });
            expect(create(CUSTOMER_ID, TENANT_ID)).toMatchObject({ reasonCode: 'tenant-membership-already-exists' });
            expect(create(CUSTOMER_ID, 'Not A Slug')).toMatchObject({ reasonCode: 'invalid-command' });

            expect(
                auditRows(filename)
                    .filter(row => String(row.action).startsWith('membership.tenant'))
                    .map(row => [row.action, row.reason_code, row.subject_id, row.tenant_id])
            ).toEqual([
                ['membership.tenant.creation_denied', 'customer-membership-unavailable', `${MEMBER_ID}:${CUSTOMER_ID}:${TENANT_ID}`, TENANT_ID],
                ['membership.tenant.creation_denied', 'tenant-unavailable', `${MEMBER_ID}:${CUSTOMER_ID}:unknown`, 'unknown'],
                ['membership.tenant.creation_denied', 'customer-unavailable', `${MEMBER_ID}:1000000099:${TENANT_ID}`, TENANT_ID],
                ['membership.tenant.created', 'completed', `${MEMBER_ID}:${CUSTOMER_ID}:${TENANT_ID}`, TENANT_ID],
                ['membership.tenant.creation_denied', 'tenant-membership-already-exists', `${MEMBER_ID}:${CUSTOMER_ID}:${TENANT_ID}`, TENANT_ID],
                ['membership.tenant.creation_denied', 'invalid-command', null, null],
            ]);
        });
    });

    it('rolls the User and its identity back if the required audit write fails', () => {
        withRuntime((runtime, filename) => {
            seed(filename);
            const connection = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                connection.connectionForInfrastructure.exec(`
                    CREATE TRIGGER reject_user_audit BEFORE INSERT ON audit_events
                    WHEN NEW.action = 'user.identity.provisioned'
                    BEGIN SELECT RAISE(FAIL, 'audit store unavailable'); END;
                `);
            } finally {
                connection.close();
            }

            expect(() =>
                services(runtime).users.execute({ issuer: ISSUER, subject: 'subject-alice', authenticatedOperator: operator })
            ).toThrow();
            expect(
                runtime.runInTransaction(transaction => transaction.identities.findUserIdByExternalIdentity(ISSUER, 'subject-alice'))
            ).toBe(undefined);
        });
    });

    it('refuses to be built without a trusted issuer or with an invalid clock bound', () => {
        withRuntime(runtime => {
            const uuidV7 = new NodeUuidV7Adapter();
            const audit = new CatalogUserIdentityAuditEventFactoryAdapter(uuidV7);
            const clock = { now: () => parseUnixTimestampSeconds(5_000) };

            expect(() => new ProvisionUserByOperatorService(runtime, clock, uuidV7, audit, [], 0)).toThrow(RangeError);
            expect(() => new ProvisionUserByOperatorService(runtime, clock, uuidV7, audit, [''], 0)).toThrow(RangeError);
            expect(() => new ProvisionUserByOperatorService(runtime, clock, uuidV7, audit, [ISSUER], -1)).toThrow(RangeError);
        });
    });
});

const services = (runtime: SqliteApplicationRuntime) => {
    const uuidV7 = new NodeUuidV7Adapter();
    const clock = { now: () => parseUnixTimestampSeconds(5_000) };
    const membershipAudit = new CatalogMembershipAuditEventFactoryAdapter(uuidV7);

    return {
        users: new ProvisionUserByOperatorService(
            runtime,
            clock,
            uuidV7,
            new CatalogUserIdentityAuditEventFactoryAdapter(uuidV7),
            [ISSUER],
            0
        ),
        customerMemberships: new CreateCustomerMembershipByOperatorService(runtime, clock, membershipAudit, 0),
        tenantMemberships: new CreateTenantMembershipByOperatorService(runtime, clock, membershipAudit, 0),
    };
};

const auditRows = (filename: string): readonly Record<string, unknown>[] => {
    const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        return reader.connectionForInfrastructure
            .prepare(
                `SELECT action, reason_code, subject_id, customer_id, tenant_id, actor_kind, actor_id, origin
                 FROM audit_events ORDER BY rowid`
            )
            .all() as readonly Record<string, unknown>[];
    } finally {
        reader.close();
    }
};

const seed = (filename: string): void => {
    const writer = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        const db = writer.connectionForInfrastructure;
        const customer = db.prepare(
            "INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, 'active', 1, 1)"
        );
        const user = db.prepare("INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, 'active', 0, 1, 1)");

        customer.run(CUSTOMER_ID, 'Customer Alpha');
        customer.run(OTHER_CUSTOMER_ID, 'Customer Beta');
        db.prepare(
            "INSERT INTO tenant_refs (customer_id, tenant_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, 'Paris', 'active', 1, 1)"
        ).run(CUSTOMER_ID, TENANT_ID);
        user.run(OPERATOR_ID);
        user.run(MEMBER_ID);
        db.prepare("INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms) VALUES (?, 'active', 1, NULL)").run(OPERATOR_ID);
        db.prepare("INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, 'active', 1, 1)").run(OPERATOR_ID, CUSTOMER_ID);
        db.prepare(`
            INSERT INTO sessions (
                session_id, user_id, customer_id, user_security_epoch, created_at_ms, last_activity_at_ms,
                idle_timeout_ms, idle_expires_at_ms, absolute_expires_at_ms, revoked_at_ms, version, authentication_connection_id
            ) VALUES (?, ?, ?, 0, 100000, 100000, 5900000, 6000000, 7000000, NULL, 0, 'test-connection')
        `).run(OPERATOR_SESSION_ID, OPERATOR_ID, CUSTOMER_ID);
        db.prepare(`
            INSERT INTO session_authentication_evidence (
                session_id, proof_version, proof_method, proof_user_verified, authenticated_at_ms, timestamp_precision_ms
            ) VALUES (?, 1, 'webauthn', 1, 4900000, 1000)
        `).run(OPERATOR_SESSION_ID);
    } finally {
        writer.close();
    }
};

const withRuntime = (run: (runtime: SqliteApplicationRuntime, filename: string) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-operator-provisioning-'));
    temporaryDirectories.push(directory);
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);

    try {
        run(runtime, filename);
    } finally {
        runtime.onApplicationShutdown();
    }
};
