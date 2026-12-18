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
import { CatalogAuthorizationDecisionAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogAuthorizationDecisionAuditEventFactoryAdapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseCustomerId, parseServicePrincipalId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import type { AuditEvent } from '../ports/AuditOutboxPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import { RecordAuthorizationDecisionDenialService, type AuthorizationDecisionDenial } from './RecordAuthorizationDecisionDenialService';

const uuidV7 = { generate: () => parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890b0') };
const customerId = parseCustomerId('018f47a2-7b3c-7def-8abc-1234567890c1');
const servicePrincipalId = parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890d1');
const userDenial: AuthorizationDecisionDenial = {
    principal: { kind: 'user', id: 'user-1' },
    customerId,
    permissionId: 'billing.invoice.read',
    reasonCode: 'no-role-assignment',
};

describe('RecordAuthorizationDecisionDenialService', () => {
    it('appends one customer-scoped event naming the refused user and permission', () => {
        const { service, appended } = createService();

        service.record(userDenial);

        expect(appended).toHaveLength(1);
        expect(appended[0]).toMatchObject({
            action: 'authorization.decision_denied',
            reasonCode: 'no-role-assignment',
            origin: 'http',
            occurredAtMs: 10_000_000,
            actor: { kind: 'user', id: 'user-1' },
            scope: { customerId },
            permissionId: 'billing.invoice.read',
        });
        expect(appended[0]).not.toHaveProperty('subject');
    });

    it('records a machine principal refusal with the machine actor', () => {
        const { service, appended } = createService();

        service.record({
            principal: { kind: 'machine-principal', id: servicePrincipalId },
            customerId,
            permissionId: 'billing.invoice.read',
            reasonCode: 'token-scope-not-granted',
        });

        expect(appended[0]).toMatchObject({
            actor: { kind: 'machine-principal', id: servicePrincipalId },
            reasonCode: 'token-scope-not-granted',
        });
    });

    it('records the same refusal once per 60 s window and counts the repeats in the log', () => {
        const nowSeconds = { value: 10_000 };
        const logSuppressed = vi.fn();
        const { service, appended } = createService({ nowSeconds, logSuppressed });

        service.record(userDenial);
        service.record(userDenial);
        nowSeconds.value = 10_059;
        service.record(userDenial);

        expect(appended).toHaveLength(1);
        expect(logSuppressed).not.toHaveBeenCalled();

        nowSeconds.value = 10_060;
        service.record(userDenial);

        expect(appended).toHaveLength(2);
        expect(logSuppressed).toHaveBeenCalledExactlyOnceWith({
            action: 'authorization.decision_denied',
            reasonCode: 'no-role-assignment',
            suppressed: 2,
            windowMs: 60_000,
        });
    });

    it('does not dedupe across different users, permissions, customers or reasons', () => {
        const { service, appended } = createService();

        service.record(userDenial);
        service.record({ ...userDenial, principal: { kind: 'user', id: 'user-2' } });
        service.record({ ...userDenial, permissionId: 'billing.invoice.write' });
        service.record({ ...userDenial, customerId: parseCustomerId('018f47a2-7b3c-7def-8abc-1234567890c2') });
        service.record({ ...userDenial, reasonCode: 'explicit-deny' });

        expect(appended).toHaveLength(5);
    });

    it('records the next occurrence when the first write failed', () => {
        let fail = true;
        const { service, appended } = createService({
            onAppend: () => {
                if (fail) {
                    throw new Error('database is locked');
                }
            },
        });

        expect(() => service.record(userDenial)).not.toThrow();
        fail = false;
        service.record(userDenial);

        expect(appended).toHaveLength(1);
    });

    it('never throws when the event is invalid or the clock fails', () => {
        const { service, appended } = createService();

        expect(() => service.record({ ...userDenial, permissionId: '*' })).not.toThrow();
        expect(() => service.record({ ...userDenial, principal: { kind: 'user', id: '' } })).not.toThrow();
        expect(appended).toHaveLength(0);
    });

    it('persists the event in a real SQLite database with the permission id column', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-decision-denial-'));
        const filename = join(directory, 'iam.sqlite');
        const runtime = new SqliteApplicationRuntime(filename);
        const reader = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

        try {
            new RecordAuthorizationDecisionDenialService(
                runtime,
                { now: () => parseUnixTimestampSeconds(10_000) },
                new CatalogAuthorizationDecisionAuditEventFactoryAdapter(uuidV7),
                'http'
            ).record(userDenial);

            expect(
                reader.connectionForInfrastructure
                    .prepare(
                        'SELECT reason_code, origin, actor_kind, actor_id, subject_type, customer_id, tenant_id, platform_scope, permission_id FROM audit_events WHERE action = ?'
                    )
                    .all('authorization.decision_denied')
            ).toEqual([
                {
                    reason_code: 'no-role-assignment',
                    origin: 'http',
                    actor_kind: 'user',
                    actor_id: 'user-1',
                    subject_type: null,
                    customer_id: customerId,
                    tenant_id: null,
                    platform_scope: 0,
                    permission_id: 'billing.invoice.read',
                },
            ]);
        } finally {
            reader.close();
            rmSync(directory, { recursive: true, force: true });
        }
    });
});

const createService = (
    options: {
        nowSeconds?: { value: number };
        logSuppressed?: (diagnostic: unknown) => void;
        onAppend?: () => void;
    } = {}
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
    const service = new RecordAuthorizationDecisionDenialService(
        unitOfWork,
        { now: () => parseUnixTimestampSeconds(nowSeconds.value) },
        new CatalogAuthorizationDecisionAuditEventFactoryAdapter(uuidV7),
        'http',
        { logSuppressed: options.logSuppressed ?? (() => undefined) }
    );

    return { service, appended };
};
