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

import { readNowMs } from '../authorization/RoleManagementSupport';
import { executeAuditedCommand } from '../commands/executeAuditedCommand';
import type { ClockPort } from '../ports/ClockPort';
import type { CustomerSessionAuditEventFactoryPort } from '../ports/CustomerSessionAuditEventFactoryPort';
import type { OperatorSessionAuditEventFactoryPort } from '../ports/OperatorSessionAuditEventFactoryPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { ProviderAccountStatus, ProviderAccountStatusReaderPort } from '../ports/ProviderAccountStatusReaderPort';
import type { UserIdentityAuditEventFactoryPort } from '../ports/UserIdentityAuditEventFactoryPort';
import { suspendActiveUserInTransaction } from '../identities/SuspendActiveUserInTransaction';

const PAGE_SIZE = 100;
const READ_CONCURRENCY = 8;
const SYSTEM_ACTOR = Object.freeze({ kind: 'system' as const, id: 'keycloak-status-sync' });
const SYSTEM_CONTEXT = Object.freeze({ origin: 'internal' as const, actor: SYSTEM_ACTOR });

export type ProviderAccountStatusSynchronizationResult = Readonly<{
    /** Active bound identities whose provider status was read this cycle. */
    scanned: number;
    /** Identities the provider confirmed as disabled. */
    disabled: number;
    /** Users actually suspended (disabled and still current when the transaction ran). */
    suspended: number;
    /** Disabled identities left for a later cycle because the per-cycle cap was reached. */
    deferred: number;
    /** `not-found` and `unavailable` answers: never an action. */
    inconclusive: number;
    /** Disabled answers dropped because the User or its binding changed after the read. */
    stale: number;
}>;

/**
 * Detects human accounts disabled at the upstream provider and blocks the matching IAM User (ADR-045, ADR-063).
 * One cycle pages the `active` Users bound to the reader's issuer, reads each account's status over the network
 * strictly outside any transaction, and suspends a User only on a confirmed `disabled`. The suspension fences on the
 * state read earlier (User still active at the same security epoch and still bound to that subject), reuses the
 * operator suspension core (epoch advance, session and refresh-family revocation, one audited transaction) under a
 * `system` actor, and has no last-platform-operator exception: a disabled provider account is not a usable operator.
 * Provider re-enablement is deliberately not observed here: a suspended User stays suspended until an operator
 * reactivates it. At most `maxSuspensionsPerCycle` Users are suspended per cycle; the rest wait for the next one.
 */
export class SynchronizeProviderAccountStatusService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly reader: ProviderAccountStatusReaderPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: UserIdentityAuditEventFactoryPort,
        private readonly sessionAuditEvents: CustomerSessionAuditEventFactoryPort,
        private readonly operatorSessionAuditEvents: OperatorSessionAuditEventFactoryPort,
        private readonly maxSuspensionsPerCycle: number
    ) {
        if (!Number.isSafeInteger(maxSuspensionsPerCycle) || maxSuspensionsPerCycle < 1) {
            throw new RangeError('Maximum suspensions per cycle must be a positive safe integer.');
        }
    }

    async runOnce(): Promise<ProviderAccountStatusSynchronizationResult> {
        const totals = { scanned: 0, disabled: 0, suspended: 0, deferred: 0, inconclusive: 0, stale: 0 };
        let afterUserId: string | undefined;

        for (;;) {
            const page = this.unitOfWork.runInTransaction(transaction =>
                transaction.identities.listActiveExternalIdentities({
                    issuer: this.reader.issuer,
                    ...(afterUserId === undefined ? {} : { afterUserId }),
                    limit: PAGE_SIZE,
                })
            );

            if (page.length === 0) {
                break;
            }

            afterUserId = page[page.length - 1]?.userId;

            for (let start = 0; start < page.length; start += READ_CONCURRENCY) {
                const chunk = page.slice(start, start + READ_CONCURRENCY);
                const statuses = await Promise.all(chunk.map(identity => this.readStatus(identity.subject)));

                for (const [index, identity] of chunk.entries()) {
                    totals.scanned += 1;

                    if (statuses[index] !== 'disabled') {
                        totals.inconclusive += statuses[index] === 'enabled' ? 0 : 1;
                        continue;
                    }

                    totals.disabled += 1;

                    if (totals.suspended >= this.maxSuspensionsPerCycle) {
                        totals.deferred += 1;
                        continue;
                    }

                    if (this.suspend(identity.userId, identity.subject, identity.securityEpoch)) {
                        totals.suspended += 1;
                    } else {
                        totals.stale += 1;
                    }
                }
            }

            if (page.length < PAGE_SIZE) {
                break;
            }
        }

        return Object.freeze(totals);
    }

    private async readStatus(subject: string): Promise<ProviderAccountStatus> {
        try {
            return await this.reader.readAccountStatus(subject);
        } catch {
            return 'unavailable';
        }
    }

    /** Returns whether this call suspended the User; `false` means the read no longer describes current state. */
    private suspend(userId: string, subject: string, expectedEpoch: number): boolean {
        const result = executeAuditedCommand<IamTransactionPort, boolean>(this.unitOfWork, transaction => {
            const nowMs = readNowMs(this.clock.now(), 'Provider account status synchronization');

            if (
                transaction.identities.findUserStatus(userId) !== 'active' ||
                transaction.identities.findUserSecurityEpoch(userId) !== expectedEpoch ||
                transaction.identities.findUserIdByExternalIdentity(this.reader.issuer, subject) !== userId
            ) {
                return { value: false };
            }

            return {
                value: true,
                auditEvents: suspendActiveUserInTransaction(
                    transaction,
                    { userId, nowMs, context: SYSTEM_CONTEXT, reasonCode: 'provider-account-disabled' },
                    this.auditEvents,
                    this.sessionAuditEvents,
                    this.operatorSessionAuditEvents
                ),
            };
        });

        return result.status === 'completed' && result.value;
    }
}
