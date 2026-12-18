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
import { CatalogMachinePrincipalAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogMachinePrincipalAuditEventFactoryAdapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseCustomerId, parseServicePrincipalId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import type { AuditEvent } from '../ports/AuditOutboxPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import { RecordMachineTokenIssuanceService } from './RecordMachineTokenIssuanceService';

const uuidV7 = { generate: () => parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890b0') };
const customerId = parseCustomerId('018f47a2-7b3c-7def-8abc-1234567890c1');
const servicePrincipalId = parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890d1');
const principal = { servicePrincipalId, customerId };

describe('RecordMachineTokenIssuanceService', () => {
    it('appends one machine.token.issued event with the principal and its customer only', () => {
        const { service, appended } = createService();

        service.record(principal);

        expect(appended).toHaveLength(1);
        expect(appended[0]).toMatchObject({
            action: 'machine.token.issued',
            reasonCode: 'completed',
            origin: 'http',
            occurredAtMs: 10_000_000,
            actor: { kind: 'machine-principal', id: servicePrincipalId },
            subject: { type: 'machine-principal', id: servicePrincipalId },
            scope: { customerId },
        });
        expect(appended[0]).not.toHaveProperty('permissionId');
        expect(appended[0]).not.toHaveProperty('machinePrincipalId');
    });

    it('records one event per principal per 60 s window and counts the repeats in the log', () => {
        const nowSeconds = { value: 10_000 };
        const logSuppressed = vi.fn();
        const { service, appended } = createService({ nowSeconds, logSuppressed });

        service.record(principal);
        service.record(principal);
        service.record(principal);
        service.record({ servicePrincipalId: parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890d2'), customerId });
        nowSeconds.value = 10_060;
        service.record(principal);

        expect(appended).toHaveLength(3);
        expect(logSuppressed).toHaveBeenCalledExactlyOnceWith({
            action: 'machine.token.issued',
            reasonCode: 'completed',
            suppressed: 2,
            windowMs: 60_000,
        });
    });

    it('never throws and records the next issuance after a failed write', () => {
        let fail = true;
        const { service, appended } = createService({
            onAppend: () => {
                if (fail) {
                    throw new Error('database is locked');
                }
            },
        });

        expect(() => service.record(principal)).not.toThrow();
        fail = false;
        service.record(principal);

        expect(appended).toHaveLength(1);
    });

    it('persists the event in a real SQLite database', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-token-issued-'));
        const filename = join(directory, 'iam.sqlite');
        const runtime = new SqliteApplicationRuntime(filename);
        const reader = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

        try {
            new RecordMachineTokenIssuanceService(
                runtime,
                { now: () => parseUnixTimestampSeconds(10_000) },
                new CatalogMachinePrincipalAuditEventFactoryAdapter(uuidV7)
            ).record(principal);

            expect(
                reader.connectionForInfrastructure
                    .prepare(
                        'SELECT reason_code, origin, actor_kind, actor_id, subject_type, subject_id, customer_id, tenant_id, permission_id, machine_principal_id FROM audit_events WHERE action = ?'
                    )
                    .all('machine.token.issued')
            ).toEqual([
                {
                    reason_code: 'completed',
                    origin: 'http',
                    actor_kind: 'machine-principal',
                    actor_id: servicePrincipalId,
                    subject_type: 'machine-principal',
                    subject_id: servicePrincipalId,
                    customer_id: customerId,
                    tenant_id: null,
                    permission_id: null,
                    machine_principal_id: null,
                },
            ]);
        } finally {
            reader.close();
            rmSync(directory, { recursive: true, force: true });
        }
    });
});

const createService = (
    options: { nowSeconds?: { value: number }; logSuppressed?: (diagnostic: unknown) => void; onAppend?: () => void } = {}
) => {
    const appended: AuditEvent[] = [];
    const nowSeconds = options.nowSeconds ?? { value: 10_000 };
    const unitOfWork = {
        runInTransaction: vi.fn(callback =>
            callback({
                auditOutbox: {
                    append: (event: AuditEvent) => {
                        options.onAppend?.();
                        appended.push(event);
                    },
                },
            })
        ),
    } as unknown as IamUnitOfWorkPort;
    const service = new RecordMachineTokenIssuanceService(
        unitOfWork,
        { now: () => parseUnixTimestampSeconds(nowSeconds.value) },
        new CatalogMachinePrincipalAuditEventFactoryAdapter(uuidV7),
        { logSuppressed: options.logSuppressed ?? (() => undefined) }
    );

    return { service, appended };
};
