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
import { CatalogOperatorSessionAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogOperatorSessionAuditEventFactoryAdapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseUuidV7 } from '../../types/UuidV7';
import type { AuditEvent } from '../ports/AuditOutboxPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import { RecordOperatorLoginRefusalService } from './RecordOperatorLoginRefusalService';

const uuidV7 = { generate: () => parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890b0') };
const clock = { now: () => parseUnixTimestampSeconds(10_000) };

describe('RecordOperatorLoginRefusalService', () => {
    it('appends one anonymous, platform-scoped session.operator.creation_denied event per refusal', () => {
        const appended: AuditEvent[] = [];
        const service = createService(appended);

        service.record('identity-unavailable', { origin: 'http', correlationId: 'corr-1' });
        service.record('authentication-proof-stale', { origin: 'http' });

        expect(appended).toHaveLength(2);
        expect(appended[0]).toMatchObject({
            action: 'session.operator.creation_denied',
            reasonCode: 'identity-unavailable',
            origin: 'http',
            occurredAtMs: 10_000_000,
            scope: { kind: 'platform' },
            correlationId: 'corr-1',
        });
        expect(appended[1]).toMatchObject({ reasonCode: 'authentication-proof-stale' });

        for (const event of appended) {
            expect(event).not.toHaveProperty('actor');
            expect(event).not.toHaveProperty('subject');
        }
    });

    it('persists the anonymous event in a real SQLite database', () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-operator-login-refusal-'));
        const filename = join(directory, 'iam.sqlite');
        const runtime = new SqliteApplicationRuntime(filename);
        const reader = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

        try {
            new RecordOperatorLoginRefusalService(
                runtime,
                clock,
                new CatalogOperatorSessionAuditEventFactoryAdapter(uuidV7)
            ).record('identity-unavailable', { origin: 'http' });

            expect(
                reader.connectionForInfrastructure
                    .prepare('SELECT reason_code, origin, actor_kind, subject_type, customer_id, tenant_id, platform_scope FROM audit_events WHERE action = ?')
                    .all('session.operator.creation_denied')
            ).toEqual([
                { reason_code: 'identity-unavailable', origin: 'http', actor_kind: null, subject_type: null, customer_id: null, tenant_id: null, platform_scope: 1 },
            ]);
        } finally {
            reader.close();
            rmSync(directory, { recursive: true, force: true });
        }
    });

    it('never throws when the event cannot be stored', () => {
        const failing = createService([], () => {
            throw new Error('database is locked');
        });

        expect(() => failing.record('identity-unavailable', { origin: 'http' })).not.toThrow();
    });
});

const createService = (appended: AuditEvent[], onAppend: () => void = () => undefined) => {
    const unitOfWork = {
        runInTransaction: vi.fn(callback =>
            callback({
                auditOutbox: {
                    append: (event: AuditEvent) => {
                        onAppend();
                        appended.push(event);
                    },
                },
            })
        ),
    } as unknown as IamUnitOfWorkPort;

    return new RecordOperatorLoginRefusalService(unitOfWork, clock, new CatalogOperatorSessionAuditEventFactoryAdapter(uuidV7));
};
