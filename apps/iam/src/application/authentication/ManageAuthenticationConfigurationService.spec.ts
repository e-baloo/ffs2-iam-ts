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
import { CatalogAuthenticationConfigurationAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogAuthenticationConfigurationAuditEventFactoryAdapter';
import { NodeUuidV7Adapter } from '../../adapters/outbound/crypto/NodeUuidV7Adapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import { ManageAuthenticationConfigurationService } from './ManageAuthenticationConfigurationService';

const CUSTOMER_ID = '1000000001';
const SUSPENDED_CUSTOMER_ID = '1000000002';
const LATER_SUSPENDED_CUSTOMER_ID = '1000000003';
const MEMBER_ID = '018f47a2-7b3c-7def-8abc-00000000c001';
const OPERATOR_ID = 'operator-1';
const OPERATOR_SESSION_ID = '018f47a2-7b3c-7def-8abc-00000000b001';
const CONNECTION_ID = 'keycloak-human';
const ISSUER = 'https://issuer.example.test/realm';
const SUBJECT = 'subject-alice';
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
const operator = operatorWith(NOW_MS - 100_000);
const staleOperator = operatorWith(NOW_MS - 400_000);

const temporaryDirectories: string[] = [];

afterEach(() => {
    for (const directory of temporaryDirectories.splice(0)) {
        rmSync(directory, { recursive: true, force: true });
    }
});

describe('authentication configuration management (ADR-087)', () => {
    it('makes a customer eligible with an approval and a policy, pinning the configured issuer, then revokes both', () => {
        withRuntime((runtime, filename) => {
            seed(filename);
            const service = serviceOver(runtime);
            const eligible = () =>
                runtime.runInTransaction(transaction =>
                    transaction.customerSelection.isEligibleCustomer({
                        userId: MEMBER_ID,
                        issuer: ISSUER,
                        subject: SUBJECT,
                        connectionId: CONNECTION_ID,
                        assuranceProfile: 'webauthn_uv_v1',
                        customerId: parseCustomerId(CUSTOMER_ID),
                    })
                );
            const approval = { customerId: CUSTOMER_ID, connectionId: CONNECTION_ID, authenticatedOperator: operator, origin: 'http' as const };
            const policy = {
                customerId: CUSTOMER_ID,
                requiredAssuranceProfile: 'webauthn_uv_v1',
                authenticatedOperator: operator,
                origin: 'http' as const,
            };

            expect(eligible()).toBe(false);
            expect(service.approveConnection(approval)).toEqual({
                status: 'completed',
                value: { customerId: CUSTOMER_ID, changed: true },
            });
            expect(eligible()).toBe(false);
            expect(service.activateAssurancePolicy(policy)).toMatchObject({ status: 'completed', value: { changed: true } });
            expect(eligible()).toBe(true);

            expect(service.revokeConnection(approval)).toMatchObject({ status: 'completed', value: { changed: true } });
            expect(eligible()).toBe(false);
            expect(service.approveConnection(approval)).toMatchObject({ status: 'completed', value: { changed: true } });
            expect(eligible()).toBe(true);
            expect(service.revokeAssurancePolicy(policy)).toMatchObject({ status: 'completed', value: { changed: true } });
            expect(eligible()).toBe(false);

            expect(
                rows(filename, 'SELECT issuer, status FROM customer_oidc_connection_approvals WHERE customer_id = ?', CUSTOMER_ID)
            ).toEqual([{ issuer: ISSUER, status: 'active' }]);
            expect(rows(filename, 'SELECT required_assurance_profile, status FROM customer_human_authentication_policies')).toEqual([
                { required_assurance_profile: 'webauthn_uv_v1', status: 'revoked' },
            ]);
        });
    });

    it('audits each real change with the kind, target and state, and nothing sensitive', () => {
        withRuntime((runtime, filename) => {
            seed(filename);
            const service = serviceOver(runtime);

            service.approveConnection({ customerId: CUSTOMER_ID, connectionId: CONNECTION_ID, authenticatedOperator: operator, origin: 'http' });
            service.activateAssurancePolicy({
                customerId: CUSTOMER_ID,
                requiredAssuranceProfile: 'webauthn_uv_v1',
                authenticatedOperator: operator,
            });
            service.revokeConnection({ customerId: CUSTOMER_ID, connectionId: CONNECTION_ID, authenticatedOperator: operator });

            expect(
                rows(
                    filename,
                    `SELECT action, reason_code, subject_type, subject_id, customer_id, actor_kind, actor_id, origin,
                            configuration_kind, configuration_status, resulting_status
                     FROM audit_events ORDER BY rowid`
                )
            ).toEqual([
                audit('oidc-connection-approval', CONNECTION_ID, 'active', 'http'),
                audit('human-assurance-policy', CUSTOMER_ID, 'active', 'internal'),
                audit('oidc-connection-approval', CONNECTION_ID, 'revoked', 'internal'),
            ]);

            const payloads = JSON.stringify(rows(filename, 'SELECT payload_json FROM outbox_events'));

            expect(payloads).not.toMatch(/issuer\.example|webauthn_uv_v1|subject-alice/);
        });
    });

    it('treats a repeated or empty command as a no-op without a new audit event', () => {
        withRuntime((runtime, filename) => {
            seed(filename);
            const service = serviceOver(runtime);
            const approval = { customerId: CUSTOMER_ID, connectionId: CONNECTION_ID, authenticatedOperator: operator };
            const policy = { customerId: CUSTOMER_ID, requiredAssuranceProfile: 'webauthn_uv_v1', authenticatedOperator: operator };

            expect(service.revokeConnection(approval)).toMatchObject({ status: 'completed', value: { changed: false } });
            expect(service.revokeAssurancePolicy(policy)).toMatchObject({ status: 'completed', value: { changed: false } });
            expect(service.approveConnection(approval)).toMatchObject({ value: { changed: true } });
            expect(service.approveConnection(approval)).toMatchObject({ status: 'completed', value: { changed: false } });
            expect(service.activateAssurancePolicy(policy)).toMatchObject({ value: { changed: true } });
            expect(service.activateAssurancePolicy(policy)).toMatchObject({ status: 'completed', value: { changed: false } });
            expect(rows(filename, 'SELECT action FROM audit_events')).toHaveLength(2);
        });
    });

    it('refuses a connection that is not the configured one, an unsupported profile and an unusable customer', () => {
        withRuntime((runtime, filename) => {
            seed(filename);
            const service = serviceOver(runtime);
            const denied = (reasonCode: string) => ({ status: 'denied', reasonCode, auditPersisted: true });

            for (const connectionId of ['other-connection', '', ` ${CONNECTION_ID}`, CONNECTION_ID.toUpperCase()]) {
                expect(
                    service.approveConnection({ customerId: CUSTOMER_ID, connectionId, authenticatedOperator: operator }),
                    connectionId
                ).toEqual(denied('connection-not-configured'));
            }

            for (const requiredAssuranceProfile of ['webauthn', '', 'WEBAUTHN_UV_V1']) {
                expect(
                    service.activateAssurancePolicy({ customerId: CUSTOMER_ID, requiredAssuranceProfile, authenticatedOperator: operator }),
                    requiredAssuranceProfile
                ).toEqual(denied('invalid-command'));
            }

            // Approving needs an active customer; an unknown one is unavailable for every change.
            expect(
                service.approveConnection({ customerId: SUSPENDED_CUSTOMER_ID, connectionId: CONNECTION_ID, authenticatedOperator: operator })
            ).toEqual(denied('customer-unavailable'));
            expect(
                service.revokeConnection({ customerId: '1000000099', connectionId: CONNECTION_ID, authenticatedOperator: operator })
            ).toEqual(denied('customer-unavailable'));
            expect(rows(filename, 'SELECT customer_id FROM customer_oidc_connection_approvals')).toEqual([]);
            expect(rows(filename, 'SELECT customer_id FROM customer_human_authentication_policies')).toEqual([]);

            const denials = rows(
                filename,
                `SELECT reason_code, subject_id, customer_id, configuration_kind, configuration_status
                 FROM audit_events WHERE action = 'authentication.configuration_change_denied' ORDER BY rowid`
            );

            expect(denials.map(row => row.reason_code)).toEqual([
                ...Array.from({ length: 4 }, () => 'connection-not-configured'),
                ...Array.from({ length: 3 }, () => 'invalid-command'),
                'customer-unavailable',
                'customer-unavailable',
            ]);
            // A denial names the kind at most: never the customer, the connection, an issuer or a profile.
            expect(denials.every(row => row.subject_id === null && row.customer_id === null && row.configuration_status === null)).toBe(true);
            expect(denials.slice(0, 4).map(row => row.configuration_kind)).toEqual(Array(4).fill('oidc-connection-approval'));
            expect(denials.slice(4, 7).map(row => row.configuration_kind)).toEqual(Array(3).fill('human-assurance-policy'));
        });
    });

    it('lets a revocation reach a suspended customer but never an approval', () => {
        withRuntime((runtime, filename) => {
            seed(filename);
            const service = serviceOver(runtime);
            const command = { customerId: LATER_SUSPENDED_CUSTOMER_ID, connectionId: CONNECTION_ID, authenticatedOperator: operator };

            expect(service.approveConnection(command)).toMatchObject({ value: { changed: true } });
            withConnection(filename, db =>
                db.prepare("UPDATE customer_refs SET status = 'suspended' WHERE customer_id = ?").run(LATER_SUSPENDED_CUSTOMER_ID)
            );

            expect(service.approveConnection(command)).toMatchObject({ status: 'denied', reasonCode: 'customer-unavailable' });
            expect(service.revokeConnection(command)).toMatchObject({ status: 'completed', value: { changed: true } });
        });
    });

    it('refuses every caller that is not an active operator with fresh proof, without naming a target', () => {
        withRuntime((runtime, filename) => {
            seed(filename);
            const service = serviceOver(runtime);

            for (const authenticatedOperator of [undefined, { userId: 'forged' }, operatorWith(NOW_MS - 100_000, 'ghost'), staleOperator]) {
                const commands = [
                    service.approveConnection({ customerId: CUSTOMER_ID, connectionId: CONNECTION_ID, authenticatedOperator }),
                    service.revokeConnection({ customerId: CUSTOMER_ID, connectionId: CONNECTION_ID, authenticatedOperator }),
                    service.activateAssurancePolicy({ customerId: CUSTOMER_ID, requiredAssuranceProfile: 'webauthn_uv_v1', authenticatedOperator }),
                    service.revokeAssurancePolicy({ customerId: CUSTOMER_ID, requiredAssuranceProfile: 'webauthn_uv_v1', authenticatedOperator }),
                ];

                for (const result of commands) {
                    expect(result).toEqual({ status: 'denied', reasonCode: 'actor-not-authorized', auditPersisted: true });
                }
            }

            expect(rows(filename, 'SELECT customer_id FROM customer_oidc_connection_approvals')).toEqual([]);
            expect(rows(filename, 'SELECT customer_id FROM customer_human_authentication_policies')).toEqual([]);

            const denials = rows(filename, 'SELECT reason_code, subject_id, customer_id, configuration_status FROM audit_events');

            expect(denials).toHaveLength(16);
            expect(denials.every(row => row.reason_code === 'actor-not-authorized' && row.subject_id === null && row.customer_id === null && row.configuration_status === null)).toBe(true);
        });
    });
});

const audit = (kind: string, subjectId: string, status: string, origin: string) => ({
    action: 'authentication.configuration_changed',
    reason_code: 'completed',
    subject_type: 'authentication-configuration',
    subject_id: subjectId,
    customer_id: CUSTOMER_ID,
    actor_kind: 'platform-operator',
    actor_id: OPERATOR_ID,
    origin,
    configuration_kind: kind,
    configuration_status: status,
    resulting_status: null,
});

const serviceOver = (runtime: SqliteApplicationRuntime) =>
    new ManageAuthenticationConfigurationService(
        runtime,
        { now: () => parseUnixTimestampSeconds(5_000) },
        new CatalogAuthenticationConfigurationAuditEventFactoryAdapter(new NodeUuidV7Adapter()),
        Object.freeze({ connectionId: CONNECTION_ID, issuer: ISSUER }),
        0
    );

const withConnection = <T>(filename: string, run: (connection: SqliteUnitOfWorkAdapter<undefined>['connectionForInfrastructure']) => T): T => {
    const unit = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        return run(unit.connectionForInfrastructure);
    } finally {
        unit.close();
    }
};

const rows = (filename: string, sql: string, ...parameters: string[]): readonly Record<string, unknown>[] =>
    withConnection(filename, db => db.prepare(sql).all(...parameters) as readonly Record<string, unknown>[]);

const withRuntime = (run: (runtime: SqliteApplicationRuntime, filename: string) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-authentication-configuration-'));
    temporaryDirectories.push(directory);
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);

    try {
        run(runtime, filename);
    } finally {
        runtime.onApplicationShutdown();
    }
};

const seed = (filename: string): void => {
    withConnection(filename, db => {
        const customer = db.prepare(
            'INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, 1, 1)'
        );
        const user = db.prepare("INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, 'active', 0, 1, 1)");

        customer.run(CUSTOMER_ID, 'Customer Alpha', 'active');
        customer.run(SUSPENDED_CUSTOMER_ID, 'Customer Beta', 'suspended');
        customer.run(LATER_SUSPENDED_CUSTOMER_ID, 'Customer Gamma', 'active');
        user.run(OPERATOR_ID);
        user.run(MEMBER_ID);
        db.prepare("INSERT INTO external_identities (issuer, subject, user_id, created_at_ms) VALUES (?, ?, ?, 1)").run(ISSUER, SUBJECT, MEMBER_ID);
        db.prepare("INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms) VALUES (?, 'active', 1, NULL)").run(OPERATOR_ID);
        db.prepare("INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, 'active', 1, 1)").run(OPERATOR_ID, CUSTOMER_ID);
        db.prepare("INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, 'active', 1, 1)").run(MEMBER_ID, CUSTOMER_ID);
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
    });
};
