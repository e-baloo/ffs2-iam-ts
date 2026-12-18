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
import { SqliteAuditOutboxAdapter } from '../../adapters/outbound/sqlite/SqliteAuditOutboxAdapter';
import { IAM_SQLITE_MIGRATIONS } from '../../adapters/outbound/sqlite/SqliteMigrations';
import { SqliteMigrationRunner } from '../../adapters/outbound/sqlite/SqliteMigrationRunner';
import { SqliteMembershipRepository } from '../../adapters/outbound/sqlite/SqliteMembershipRepository';
import { SqliteOperatorSessionRepository } from '../../adapters/outbound/sqlite/SqliteOperatorSessionRepository';
import { SqliteSessionRepository } from '../../adapters/outbound/sqlite/SqliteSessionRepository';
import { SqlitePlatformOperatorRepository } from '../../adapters/outbound/sqlite/SqlitePlatformOperatorRepository';
import { SqliteCustomerSelectionRepository } from '../../adapters/outbound/sqlite/SqliteCustomerSelectionRepository';
import { SqliteUserIdentityRepository } from '../../adapters/outbound/sqlite/SqliteUserIdentityRepository';
import { SqliteAuthenticationConfigurationRepository } from '../../adapters/outbound/sqlite/SqliteAuthenticationConfigurationRepository';
import { SqliteMachinePrincipalRepository } from '../../adapters/outbound/sqlite/SqliteMachinePrincipalRepository';
import { SqliteMachineTokenScopePolicyRepository } from '../../adapters/outbound/sqlite/SqliteMachineTokenScopePolicyRepository';
import { SqlitePermissionCatalogAdministrationRepository } from '../../adapters/outbound/sqlite/SqlitePermissionCatalogAdministrationRepository';
import { SqliteOrganizationProjectionRepository } from '../../adapters/outbound/sqlite/SqliteOrganizationProjectionRepository';
import { SqliteOrganizationSyncRepository } from '../../adapters/outbound/sqlite/SqliteOrganizationSyncRepository';
import { SqliteRoleRepository } from '../../adapters/outbound/sqlite/SqliteRoleRepository';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import type { IamTransactionPort } from '../ports/IamTransactionPort';
import { executeAuditedCommand, IamCommandDenied } from './executeAuditedCommand';

type TestTransaction = IamTransactionPort & {
    readonly insertBusinessRecord: (id: string) => void;
};

const event = (eventId: string, action: string, reasonCode: string) => ({
    eventId,
    schemaVersion: 1,
    occurredAtMs: 1_000,
    action,
    reasonCode,
    origin: 'internal',
});

describe('executeAuditedCommand', () => {
    it('commits business state and success audit/outbox in the same transaction', () => {
        withUnitOfWork(unitOfWork => {
            const result = executeAuditedCommand(unitOfWork, transaction => {
                transaction.insertBusinessRecord('created-1');
                return {
                    value: 'created-1',
                    auditEvent: event('event-success-1', 'user.identity.provisioned', 'completed'),
                };
            });

            expect(result).toEqual({ status: 'completed', value: 'created-1' });
            expect(readCounts(unitOfWork.connectionForInfrastructure)).toEqual({
                business: 1,
                audit: 1,
                outbox: 1,
            });
        });
    });

    it('rolls back a denied command before durably recording its denial', () => {
        withUnitOfWork(unitOfWork => {
            const result = executeAuditedCommand(unitOfWork, transaction => {
                transaction.insertBusinessRecord('must-rollback');
                throw new IamCommandDenied(
                    'membership-inactive',
                    event('event-denial-1', 'membership.customer.creation_denied', 'membership-already-exists')
                );
            });

            expect(result).toEqual({
                status: 'denied',
                reasonCode: 'membership-inactive',
                auditPersisted: true,
            });
            expect(readCounts(unitOfWork.connectionForInfrastructure)).toEqual({
                business: 0,
                audit: 1,
                outbox: 1,
            });
        });
    });

    it('never converts an infrastructure exception into a business denial', () => {
        withUnitOfWork(unitOfWork => {
            expect(() =>
                executeAuditedCommand(unitOfWork, transaction => {
                    transaction.insertBusinessRecord('infrastructure-error');
                    throw new Error('disk unavailable');
                })
            ).toThrow('disk unavailable');
            expect(readCounts(unitOfWork.connectionForInfrastructure)).toEqual({
                business: 0,
                audit: 0,
                outbox: 0,
            });
        });
    });

    it('keeps the denial when audit persistence fails after rollback', () => {
        withUnitOfWork(unitOfWork => {
            unitOfWork.runInTransaction(transaction =>
                transaction.auditOutbox.append(event('duplicate-event', 'user.identity.provisioned', 'completed'))
            );

            const result = executeAuditedCommand(unitOfWork, transaction => {
                transaction.insertBusinessRecord('must-rollback');
                throw new IamCommandDenied(
                    'forbidden',
                    event('duplicate-event', 'user.identity.provision_denied', 'user-id-already-exists')
                );
            });

            expect(result).toEqual({ status: 'denied', reasonCode: 'forbidden', auditPersisted: false });
            expect(readCounts(unitOfWork.connectionForInfrastructure)).toEqual({
                business: 0,
                audit: 1,
                outbox: 1,
            });
        });
    });

    it('blocks successful state changes and preserves denials during a simulated audit-store outage', () => {
        withUnitOfWork(unitOfWork => {
            unitOfWork.connectionForInfrastructure.exec(`
                CREATE TRIGGER reject_audit_writes
                BEFORE INSERT ON audit_events
                BEGIN
                    SELECT RAISE(FAIL, 'audit store unavailable');
                END;
            `);

            expect(() =>
                executeAuditedCommand(unitOfWork, transaction => {
                    transaction.insertBusinessRecord('must-not-commit');
                    return {
                        value: 'must-not-commit',
                        auditEvent: event('event-outage-success', 'user.identity.provisioned', 'completed'),
                    };
                })
            ).toThrow('audit store unavailable');

            const denied = executeAuditedCommand(unitOfWork, transaction => {
                transaction.insertBusinessRecord('denied-and-rolled-back');
                throw new IamCommandDenied(
                    'forbidden',
                    event('event-outage-denial', 'session.customer.creation_denied', 'customer-session-creation-unavailable')
                );
            });

            expect(denied).toEqual({ status: 'denied', reasonCode: 'forbidden', auditPersisted: false });
            expect(readCounts(unitOfWork.connectionForInfrastructure)).toEqual({
                business: 0,
                audit: 0,
                outbox: 0,
            });
        });
    });
});

const withUnitOfWork = (run: (unitOfWork: SqliteUnitOfWorkAdapter<TestTransaction>) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-audited-command-'));
    const filename = join(directory, 'iam.sqlite');
    const bootstrap = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        new SqliteMigrationRunner(bootstrap.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();
        bootstrap.connectionForInfrastructure.exec(
            'CREATE TABLE command_test_records (id TEXT PRIMARY KEY NOT NULL) STRICT;'
        );
    } finally {
        bootstrap.close();
    }

    const unitOfWork = new SqliteUnitOfWorkAdapter<TestTransaction>(filename, connection => ({
        auditOutbox: new SqliteAuditOutboxAdapter(connection),
        identities: new SqliteUserIdentityRepository(connection),
        memberships: new SqliteMembershipRepository(connection),
        sessions: new SqliteSessionRepository(connection),
        operatorSessions: new SqliteOperatorSessionRepository(connection),
        platformOperators: new SqlitePlatformOperatorRepository(connection),
        customerSelection: new SqliteCustomerSelectionRepository(connection),
        machinePrincipals: new SqliteMachinePrincipalRepository(connection),
        authenticationConfiguration: new SqliteAuthenticationConfigurationRepository(connection),
        machineTokenScopePolicy: new SqliteMachineTokenScopePolicyRepository(connection),
        permissionCatalogs: new SqlitePermissionCatalogAdministrationRepository(connection),
        roles: new SqliteRoleRepository(connection),
        organizationProjection: new SqliteOrganizationProjectionRepository(connection),
        organizationSync: new SqliteOrganizationSyncRepository(connection),
        insertBusinessRecord: id => {
            connection.prepare('INSERT INTO command_test_records (id) VALUES (?)').run(id);
        },
    }));

    try {
        run(unitOfWork);
    } finally {
        unitOfWork.close();
        rmSync(directory, { recursive: true, force: true });
    }
};

const readCounts = (connection: SqliteUnitOfWorkAdapter<TestTransaction>['connectionForInfrastructure']) =>
    connection.prepare(`
        SELECT
            (SELECT count(*) FROM command_test_records) AS business,
            (SELECT count(*) FROM audit_events) AS audit,
            (SELECT count(*) FROM outbox_events) AS outbox
    `).get() as { readonly business: number; readonly audit: number; readonly outbox: number };
