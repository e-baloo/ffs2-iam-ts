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
import { describe, expect, it, vi } from 'vitest';
import type { AuditEvent } from '../ports/AuditOutboxPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { SynchronousTransactionResult } from '../ports/UnitOfWorkPort';
import type {
    CustomerSessionAuditEventFactoryPort,
    CustomerSessionAuditInput,
} from '../ports/CustomerSessionAuditEventFactoryPort';
import { NodeUuidV7Adapter } from '../../adapters/outbound/crypto/NodeUuidV7Adapter';
import { NodeRefreshCredentialAdapter } from '../../adapters/outbound/crypto/NodeRefreshCredentialAdapter';
import type { AuditFailureLoggerPort } from '../ports/AuditFailureLoggerPort';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from '../../adapters/outbound/sqlite/SqliteMigrations';
import { SqliteMigrationRunner } from '../../adapters/outbound/sqlite/SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { CreateCustomerSessionService } from './CreateCustomerSessionService';

const verifiedEvidence = {
    issuer: 'https://keycloak.example.test/oidc',
    subject: 'subject-user-active',
    proof: {
        version: 1 as const,
        method: 'webauthn' as const,
        uv: true as const,
        authenticated_at_ms: 1_250,
    },
    timestampPrecisionMs: 1_000,
};

const sessionCommand = (overrides: Partial<Parameters<CreateCustomerSessionService['execute']>[0]> = {}) => ({
    sessionId: 'session-new-1',
    userId: 'user-active',
    customerId: '1000000001',
    idleTimeoutMs: 2_000,
    refreshLifetimeMs: 3_000,
    absoluteExpiresAtMs: 5_000,
    authenticationConnectionId: 'human-connection-v1',
    verifiedAuthenticationEvidence: verifiedEvidence,
    auditContext: {
        origin: 'internal' as const,
        actor: { kind: 'platform-operator' as const, id: 'operator-1' },
        correlationId: 'session-creation-request-1',
    },
    ...overrides,
});

describe('CreateCustomerSessionService', () => {
    it('creates only with an active membership, samples time inside the transaction, and audits atomically', () => {
        withSeededRuntime((runtime, filename) => {
            let transactionOpen = false;
            const transactionAwareUnitOfWork: IamUnitOfWorkPort = {
                runInTransaction<T>(
                    operation: (transaction: IamTransactionPort) => SynchronousTransactionResult<T>
                ): T {
                    return runtime.runInTransaction(transaction => {
                        transactionOpen = true;

                        try {
                            return operation(transaction);
                        } finally {
                            transactionOpen = false;
                        }
                    });
                },
            };
            const service = createService(transactionAwareUnitOfWork, () => {
                expect(transactionOpen).toBe(true);
                return parseUnixTimestampSeconds(2);
            });

            expect(service.execute(sessionCommand())).toEqual({
                status: 'completed',
                value: {
                    sessionId: 'session-new-1',
                    refreshCredential: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
                    refreshCredentialExpiresAtMs: 4_000,
                },
            });
            expect(
                runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession('session-new-1'))
            ).toMatchObject({
                userId: 'user-active',
                customerId: '1000000001',
                createdAtMs: 2_000,
                lastActivityAtMs: 2_000,
                idleTimeoutMs: 2_000,
                idleExpiresAtMs: 4_000,
                absoluteExpiresAtMs: 5_000,
                authenticationEvidence: {
                    proof: verifiedEvidence.proof,
                    timestampPrecisionMs: 1_000,
                },
                version: 0,
            });

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure.prepare('SELECT action, reason_code FROM audit_events').all()
                ).toEqual([{ action: 'session.customer.created', reason_code: 'completed' }]);
                expect(
                    reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM outbox_events').get()
                ).toEqual({ count: 1 });
            } finally {
                reader.close();
            }
        });
    });

    it('durably denies ineligible membership and deadlines that expired before transaction admission', () => {
        withSeededRuntime((runtime, filename) => {
            const service = createService(runtime);

            expect(service.execute(sessionCommand())).toEqual({
                status: 'denied',
                reasonCode: 'customer-session-creation-unavailable',
                auditPersisted: true,
            });
            expect(
                service.execute(sessionCommand({ sessionId: 'session-expired-deadline', absoluteExpiresAtMs: 1_500 }))
            ).toEqual({
                status: 'denied',
                reasonCode: 'resolved-session-deadline-expired',
                auditPersisted: true,
            });

            expect(
                runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession('session-new-1'))
            ).toBeUndefined();

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM audit_events').get()
                ).toEqual({ count: 2 });
            } finally {
                reader.close();
            }
        }, false);
    });

    it('binds persisted authentication proof to the exact pre-provisioned issuer and subject', () => {
        withSeededRuntime(runtime => {
            const service = createService(runtime);

            expect(service.execute(sessionCommand())).toMatchObject({ status: 'completed' });
            expect(
                runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession('session-new-1'))
                    ?.authenticationEvidence
            ).toEqual({ proof: verifiedEvidence.proof, timestampPrecisionMs: 1_000 });
            expect(
                runtime.runInTransaction(transaction =>
                    transaction.sessions.recordAuthorizedActivity('session-new-1', 2_500)
                )
            ).toMatchObject({
                status: 'recorded',
                session: {
                    authenticationEvidence: {
                        proof: verifiedEvidence.proof,
                        timestampPrecisionMs: 1_000,
                    },
                },
            });

            expect(
                service.execute(
                    sessionCommand({
                        sessionId: 'session-wrong-identity',
                        verifiedAuthenticationEvidence: { ...verifiedEvidence, subject: 'different-subject' },
                    })
                )
            ).toMatchObject({ status: 'denied', reasonCode: 'customer-session-creation-unavailable' });
            expect(
                runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession('session-wrong-identity'))
            ).toBeUndefined();
        });
    });

    it('rejects malformed or weak evidence before opening a transaction', () => {
        const runInTransaction = vi.fn();
        const service = createService({ runInTransaction } as unknown as IamUnitOfWorkPort);

        expect(() =>
            service.execute(
                sessionCommand({
                    verifiedAuthenticationEvidence: {
                        ...verifiedEvidence,
                        proof: { ...verifiedEvidence.proof, uv: false as never },
                    },
                })
            )
        ).toThrow('Customer session creation command is invalid.');
        expect(runInTransaction).not.toHaveBeenCalled();
    });

    it('rolls back the session row when required success audit persistence fails', () => {
        withSeededRuntime((runtime, filename) => {
            const triggerConnection = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                triggerConnection.connectionForInfrastructure.exec(`
                    CREATE TRIGGER reject_customer_session_audit
                    BEFORE INSERT ON audit_events
                    BEGIN
                        SELECT RAISE(FAIL, 'audit store unavailable');
                    END;
                `);
            } finally {
                triggerConnection.close();
            }

            expect(() => createService(runtime).execute(sessionCommand())).toThrow('audit store unavailable');
            expect(
                runtime.runInTransaction(transaction => transaction.sessions.findCustomerSession('session-new-1'))
            ).toBeUndefined();
        });
    });
});

const createService = (
    unitOfWork: IamUnitOfWorkPort,
    now: () => ReturnType<typeof parseUnixTimestampSeconds> = () => parseUnixTimestampSeconds(2)
): CreateCustomerSessionService => {
    let eventNumber = 0;
    const auditEvents: CustomerSessionAuditEventFactoryPort = {
        customerSessionCreated: input =>
            buildEvent(`customer-session-event-${++eventNumber}`, 'session.customer.created', 'completed', input),
        customerSessionCreationDenied: input =>
            buildEvent(
                `customer-session-event-${++eventNumber}`,
                'session.customer.creation_denied',
                input.reasonCode,
                input
            ),
        customerSessionRevoked: input =>
            buildEvent(`customer-session-event-${++eventNumber}`, 'session.customer.revoked', 'completed', input),
        customerSessionRevocationDenied: input => ({
            eventId: `customer-session-event-${++eventNumber}`,
            schemaVersion: 1,
            occurredAtMs: input.occurredAtMs,
            action: 'session.customer.revocation_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
            ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
        }),
        customerSessionLoggedOut: input =>
            buildEvent(`customer-session-event-${++eventNumber}`, 'session.customer.logout', 'completed', input),
        customerSessionLogoutDenied: input => ({
            eventId: `customer-session-event-${++eventNumber}`,
            schemaVersion: 1,
            occurredAtMs: input.occurredAtMs,
            action: 'session.customer.logout_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.userId === undefined ? {} : { actor: { kind: 'user' as const, id: input.userId } }),
            ...(input.userId === undefined ? {} : { subject: { type: 'customer-session' as const, id: input.userId } }),
            ...(input.customerId === undefined ? {} : { scope: { customerId: input.customerId } }),
        }),
        customerSessionSwitched: input => ({
            ...buildEvent(`customer-session-event-${++eventNumber}`, 'session.customer.switched', 'completed', {
                userId: input.userId,
                customerId: input.targetCustomerId,
                occurredAtMs: input.occurredAtMs,
                context: input.context,
            }),
            previousCustomerId: input.previousCustomerId,
            targetCustomerId: input.targetCustomerId,
        }),
        customerSessionSwitchDenied: input => ({
            eventId: `customer-session-event-${++eventNumber}`,
            schemaVersion: 1,
            occurredAtMs: input.occurredAtMs,
            action: 'session.customer.switch_denied',
            reasonCode: input.reasonCode,
            origin: input.context.origin,
            ...(input.userId === undefined
                ? { actor: { kind: 'system' as const, id: 'iam' } }
                : {
                      actor: { kind: 'user' as const, id: input.userId },
                      subject: { type: 'customer-session' as const, id: input.userId },
                  }),
        }),
        refreshCredentialReplayDetected: input =>
            buildEvent(
                `customer-session-event-${++eventNumber}`,
                'session.refresh.replay_detected',
                'refresh-credential-reuse',
                input
            ),
    };

    return new CreateCustomerSessionService(
        unitOfWork,
        { now },
        auditEvents,
        new NodeUuidV7Adapter(),
        new NodeRefreshCredentialAdapter()
    );
};

const buildEvent = (
    eventId: string,
    action: string,
    reasonCode: string,
    input: CustomerSessionAuditInput
): AuditEvent => ({
    eventId,
    schemaVersion: 1,
    occurredAtMs: input.occurredAtMs,
    action,
    reasonCode,
    origin: input.context.origin,
    ...(input.context.actor === undefined ? {} : { actor: input.context.actor }),
    subject: { type: 'user', id: input.userId },
    scope: { customerId: input.customerId },
    ...(input.context.correlationId === undefined ? {} : { correlationId: input.context.correlationId }),
});

const withSeededRuntime = (
    run: (runtime: SqliteApplicationRuntime, filename: string) => void,
    includeMembership = true
): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-create-customer-session-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        bootstrap.connectionForInfrastructure.exec(`
            INSERT INTO users (user_id, status, created_at_ms, updated_at_ms)
            VALUES ('user-active', 'active', 1, 1);
            INSERT INTO external_identities (issuer, subject, user_id, created_at_ms)
            VALUES ('https://keycloak.example.test/oidc', 'subject-user-active', 'user-active', 1);
            INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
            VALUES ('1000000001', 'Customer Alpha', 'active', 1, 1);
            INSERT INTO customer_oidc_connection_approvals (
                customer_id, connection_id, issuer, status, created_at_ms, updated_at_ms
            ) VALUES ('1000000001', 'human-connection-v1', 'https://keycloak.example.test/oidc', 'active', 1, 1);
            INSERT INTO customer_human_authentication_policies (
                customer_id, required_assurance_profile, status, created_at_ms, updated_at_ms
            ) VALUES ('1000000001', 'webauthn_uv_v1', 'active', 1, 1);
        `);

        if (includeMembership) {
            bootstrap.connectionForInfrastructure.exec(`
                INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms)
                VALUES ('user-active', '1000000001', 'active', 1, 1);
            `);
        }
    } finally {
        bootstrap.close();
    }

    const failureLogger: AuditFailureLoggerPort = { log: vi.fn() };
    const runtime = new SqliteApplicationRuntime(filename, undefined, failureLogger);

    try {
        run(runtime, filename);
    } finally {
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
