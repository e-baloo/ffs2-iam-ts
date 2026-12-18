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

import { describe, expect, it, vi } from 'vitest';
import { CatalogCustomerSelectionAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogCustomerSelectionAuditEventFactoryAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseUuidV7 } from '../../types/UuidV7';
import type { AuditEvent } from '../ports/AuditOutboxPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import { RecordCustomerLoginRefusalService } from './RecordCustomerLoginRefusalService';

const uuidV7 = { generate: () => parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890b0') };
const clock = { now: () => parseUnixTimestampSeconds(10_000) };

describe('RecordCustomerLoginRefusalService', () => {
    it('appends one anonymous authentication.login_denied event per refusal', () => {
        const appended: AuditEvent[] = [];
        const service = createService(appended);

        service.record('identity-unavailable', { origin: 'http', correlationId: 'corr-1' });
        service.record('authentication-proof-stale', { origin: 'http' });

        expect(appended).toHaveLength(2);
        expect(appended[0]).toMatchObject({
            action: 'authentication.login_denied',
            reasonCode: 'identity-unavailable',
            origin: 'http',
            occurredAtMs: 10_000_000,
            actor: { kind: 'system', id: 'iam' },
            correlationId: 'corr-1',
        });
        expect(appended[1]).toMatchObject({ reasonCode: 'authentication-proof-stale' });

        for (const event of appended) {
            expect(event).not.toHaveProperty('subject');
            expect(event).not.toHaveProperty('scope');
        }
    });

    it('never throws when the event cannot be built or stored', () => {
        const failingStore = createService([], () => {
            throw new Error('database is locked');
        });

        expect(() => failingStore.record('identity-unavailable', { origin: 'http' })).not.toThrow();
        // A reason outside the closed set is rejected by the catalog and swallowed.
        expect(() =>
            createService([]).record('no-eligible-customer' as never, { origin: 'http' })
        ).not.toThrow();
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

    return new RecordCustomerLoginRefusalService(
        unitOfWork,
        clock,
        new CatalogCustomerSelectionAuditEventFactoryAdapter(uuidV7)
    );
};
