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
import { SqliteOutboxDeliveryAdapter } from './SqliteOutboxDeliveryAdapter';
import type {
    OutboxClaimRequest,
    OutboxDeliveryPort,
    OutboxFailureUpdate,
    LeasedOutboxEvent,
} from '../../../application/ports/OutboxDeliveryPort';

/** Owns the process SQLite connection and refuses startup unless bundled migrations succeed. */
export class SqliteApplicationRuntime implements IamUnitOfWorkPort, OutboxDeliveryPort {
    private readonly unitOfWork: SqliteUnitOfWorkAdapter<IamTransactionPort>;
    private readonly outboxDelivery: SqliteOutboxDeliveryAdapter;

    constructor(filename: string) {
        const unitOfWork = new SqliteUnitOfWorkAdapter(filename, connection =>
            Object.freeze({
                auditOutbox: new SqliteAuditOutboxAdapter(connection),
                memberships: new SqliteMembershipRepository(connection),
            })
        );

        try {
            new SqliteMigrationRunner(
                unitOfWork.connectionForInfrastructure,
                IAM_SQLITE_MIGRATIONS
            ).migrate();
        } catch (error) {
            unitOfWork.close();
            throw error;
        }

        this.unitOfWork = unitOfWork;
        this.outboxDelivery = new SqliteOutboxDeliveryAdapter(unitOfWork.connectionForInfrastructure);
    }

    runInTransaction<T>(
        operation: (transaction: IamTransactionPort) => SynchronousTransactionResult<T>
    ): T {
        return this.unitOfWork.runInTransaction(operation);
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

    /** NestJS invokes this after application shutdown; repeated calls are safe. */
    onApplicationShutdown(): void {
        this.unitOfWork.close();
    }
}
