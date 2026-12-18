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

import { SqliteMigrationRunner } from './SqliteMigrationRunner';
import { IAM_SQLITE_MIGRATIONS } from './SqliteMigrations';
import { SqliteUnitOfWorkAdapter } from './SqliteUnitOfWorkAdapter';
import { SqliteAuditOutboxAdapter } from './SqliteAuditOutboxAdapter';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../../../application/ports/IamTransactionPort';
import type { SynchronousTransactionResult } from '../../../application/ports/UnitOfWorkPort';
import { SqliteMembershipRepository } from './SqliteMembershipRepository';
import { SqliteOrganizationProjectionRepository } from './SqliteOrganizationProjectionRepository';
import { SqliteOrganizationSyncRepository } from './SqliteOrganizationSyncRepository';
import { SqliteRoleRepository } from './SqliteRoleRepository';
import { SqliteUserIdentityRepository } from './SqliteUserIdentityRepository';
import { SqliteOperatorSessionRepository } from './SqliteOperatorSessionRepository';
import { SqliteSessionRepository } from './SqliteSessionRepository';
import { SqlitePlatformOperatorRepository } from './SqlitePlatformOperatorRepository';
import { SqliteCustomerSelectionRepository } from './SqliteCustomerSelectionRepository';
import { SqliteAuthenticationConfigurationRepository } from './SqliteAuthenticationConfigurationRepository';
import { SqliteMachinePrincipalRepository } from './SqliteMachinePrincipalRepository';
import { SqliteMachineTokenScopePolicyRepository } from './SqliteMachineTokenScopePolicyRepository';
import { SqlitePermissionCatalogAdministrationRepository } from './SqlitePermissionCatalogAdministrationRepository';
import { SqliteOutboxDeliveryAdapter } from './SqliteOutboxDeliveryAdapter';
import type {
    OutboxClaimRequest,
    OutboxDeliveryPort,
    OutboxFailureUpdate,
    LeasedOutboxEvent,
} from '../../../application/ports/OutboxDeliveryPort';
import type { OutboxDeliveryMetricsSnapshot, OutboxMetricsPort } from '../../../application/ports/OutboxMetricsPort';
import { InMemoryAuditWriteMetricsAdapter } from '../metrics/InMemoryAuditWriteMetricsAdapter';
import type { AuditWriteMetricsPort } from '../../../application/ports/AuditWriteMetricsPort';
import { performance } from 'node:perf_hooks';
import type { AuditEvent } from '../../../application/ports/AuditOutboxPort';
import { isApprovedAuditEvent } from '../../../application/ports/AuditEventCatalog';
import type { AuditAction, AuditReasonCode } from '../../../application/ports/AuditEventCatalog';
import type { AuditFailureLoggerPort } from '../../../application/ports/AuditFailureLoggerPort';
import { UuidV7Schema } from '../../../types/UuidV7';
import { SqliteAuditRetentionMaintenanceAdapter } from './SqliteAuditRetentionMaintenanceAdapter';
import { SqliteSessionRetentionMaintenanceAdapter } from './SqliteSessionRetentionMaintenanceAdapter';
import { SqliteMaintenanceLeaseAdapter } from './SqliteMaintenanceLeaseAdapter';
import type { DatabaseReadinessPort } from '../../../application/ports/DatabaseReadinessPort';
import type { MaintenanceLeasePort } from '../../../application/ports/MaintenanceLeasePort';
import type { SessionRetentionMaintenancePort } from '../../../application/ports/SessionRetentionMaintenancePort';
import { ConsoleAuditFailureLoggerAdapter } from '../logging/ConsoleAuditFailureLoggerAdapter';
import type {
    AuditRetentionMaintenancePort,
    PublishedAuditCandidate,
} from '../../../application/ports/AuditRetentionMaintenancePort';

/**
 * How a process treats the schema when it opens the database: `migrate` applies the bundled migrations and
 * refuses startup if they fail; `require-current` never writes the schema and refuses startup unless every
 * bundled migration is already applied (the processes started beside a dedicated migration run).
 */
export type SqliteSchemaMode = 'migrate' | 'require-current';

/** Owns the process SQLite connection and refuses startup unless the schema is as the mode requires. */
export class SqliteApplicationRuntime
    implements
        IamUnitOfWorkPort,
        OutboxDeliveryPort,
        OutboxMetricsPort,
        AuditRetentionMaintenancePort,
        SessionRetentionMaintenancePort,
        MaintenanceLeasePort,
        DatabaseReadinessPort
{
    private readonly unitOfWork: SqliteUnitOfWorkAdapter<IamTransactionPort>;
    private readonly outboxDelivery: SqliteOutboxDeliveryAdapter;
    private readonly auditRetention: SqliteAuditRetentionMaintenanceAdapter;
    private readonly sessionRetention: SqliteSessionRetentionMaintenanceAdapter;
    private readonly maintenanceLeases: SqliteMaintenanceLeaseAdapter;
    private readonly auditFailureLogger: AuditFailureLoggerPort;
    readonly auditWriteMetrics: AuditWriteMetricsPort;

    constructor(
        filename: string,
        auditWriteMetrics: AuditWriteMetricsPort = new InMemoryAuditWriteMetricsAdapter(),
        auditFailureLogger: AuditFailureLoggerPort = new ConsoleAuditFailureLoggerAdapter(),
        schemaMode: SqliteSchemaMode = 'migrate'
    ) {
        this.auditWriteMetrics = auditWriteMetrics;
        this.auditFailureLogger = auditFailureLogger;
        const unitOfWork = new SqliteUnitOfWorkAdapter(filename, connection =>
            Object.freeze({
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
            })
        );

        try {
            const migrations = new SqliteMigrationRunner(unitOfWork.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS);

            if (schemaMode === 'migrate') {
                migrations.migrate();
            } else {
                migrations.assertCurrent();
            }
        } catch (error) {
            unitOfWork.close();
            throw error;
        }

        this.unitOfWork = unitOfWork;
        this.outboxDelivery = new SqliteOutboxDeliveryAdapter(unitOfWork.connectionForInfrastructure);
        this.auditRetention = new SqliteAuditRetentionMaintenanceAdapter(unitOfWork.connectionForInfrastructure);
        this.sessionRetention = new SqliteSessionRetentionMaintenanceAdapter(unitOfWork.connectionForInfrastructure);
        this.maintenanceLeases = new SqliteMaintenanceLeaseAdapter(unitOfWork.connectionForInfrastructure);
    }

    runInTransaction<T>(
        operation: (transaction: IamTransactionPort) => SynchronousTransactionResult<T>
    ): T {
        const startedAt = performance.now();
        let auditAppendAttempted = false;
        let failedAuditEvent: AuditEvent | undefined;

        try {
            const result = this.unitOfWork.runInTransaction(transaction =>
                operation(
                    Object.freeze({
                        ...transaction,
                        auditOutbox: Object.freeze({
                            append: (event: AuditEvent): void => {
                                auditAppendAttempted = true;
                                failedAuditEvent = event;
                                transaction.auditOutbox.append(event);
                            },
                        }),
                    })
                )
            );

            if (auditAppendAttempted) {
                this.recordAuditTransaction(performance.now() - startedAt, true);
            }

            return result;
        } catch (error) {
            if (auditAppendAttempted) {
                this.recordAuditTransaction(performance.now() - startedAt, false);
                this.logAuditFailure(failedAuditEvent);
            }

            throw error;
        }
    }

    claimBatch(request: OutboxClaimRequest): readonly LeasedOutboxEvent[] {
        return this.outboxDelivery.claimBatch(request);
    }

    markPublished(eventId: string, leaseOwner: string, publishedAtMs: number): boolean {
        return this.outboxDelivery.markPublished(eventId, leaseOwner, publishedAtMs);
    }

    recordFailure(update: OutboxFailureUpdate): boolean {
        return this.outboxDelivery.recordFailure(update);
    }

    readMetrics(nowMs: number): OutboxDeliveryMetricsSnapshot {
        return this.outboxDelivery.readMetrics(nowMs);
    }

    listPublishedCandidates(notAfterMs: number, limit: number): readonly PublishedAuditCandidate[] {
        return this.auditRetention.listPublishedCandidates(notAfterMs, limit);
    }

    deletePublishedEvidence(eventIds: readonly string[]): number {
        return this.auditRetention.deletePublishedEvidence(eventIds);
    }

    tryAcquire(task: string, owner: string, nowMs: number, ttlMs: number): boolean {
        return this.maintenanceLeases.tryAcquire(task, owner, nowMs, ttlMs);
    }

    purgeEndedCustomerSessions(notAfterMs: number, limit: number): number {
        return this.sessionRetention.purgeEndedCustomerSessions(notAfterMs, limit);
    }

    purgeEndedOperatorSessions(notAfterMs: number, limit: number): number {
        return this.sessionRetention.purgeEndedOperatorSessions(notAfterMs, limit);
    }

    purgeFinishedSelectionContexts(notAfterMs: number, limit: number): number {
        return this.sessionRetention.purgeFinishedSelectionContexts(notAfterMs, limit);
    }

    /** Reads one row of the migration history: it fails once the connection is closed or the file is unreadable. */
    isReadable(): boolean {
        try {
            this.unitOfWork.connectionForInfrastructure.prepare('SELECT 1 FROM iam_schema_migrations LIMIT 1').get();

            return true;
        } catch {
            return false;
        }
    }

    /** NestJS invokes this after application shutdown; repeated calls are safe. */
    onApplicationShutdown(): void {
        this.unitOfWork.close();
    }

    private recordAuditTransaction(durationMs: number, committed: boolean): void {
        try {
            this.auditWriteMetrics.recordWrite(durationMs, committed);
        } catch {
            // Operational telemetry must not alter committed transaction outcomes.
        }
    }

    private logAuditFailure(event: AuditEvent | undefined): void {
        const eventId = event === undefined ? undefined : UuidV7Schema.safeParse(event.eventId);
        const hasApprovedCodes = event !== undefined && isApprovedAuditEvent(event.action, event.reasonCode);

        try {
            this.auditFailureLogger.log({
                failureCode: 'audit-transaction-rolled-back',
                operation: 'audit-outbox-append',
                ...(eventId?.success === true ? { eventId: eventId.data } : {}),
                ...(hasApprovedCodes && event !== undefined
                    ? {
                          action: event.action as AuditAction,
                          reasonCode: event.reasonCode as AuditReasonCode,
                      }
                    : {}),
            });
        } catch {
            // Console diagnostics are best-effort and never alter transaction outcomes.
        }
    }
}
