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
import { CatalogMachinePrincipalAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogMachinePrincipalAuditEventFactoryAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseCustomerId, parseServicePrincipalId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import type { AuditEvent } from '../ports/AuditOutboxPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import { RecordMachineTokenIssuanceDenialService } from './RecordMachineTokenIssuanceDenialService';

const uuidV7 = { generate: () => parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890b0') };
const clock = { now: () => parseUnixTimestampSeconds(10_000) };

describe('RecordMachineTokenIssuanceDenialService', () => {
    it('appends one http-origin refusal event, with the principal only when one is given', () => {
        const appended: AuditEvent[] = [];
        const service = createService(appended);
        const servicePrincipalId = parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890ac');
        const customerId = parseCustomerId('1000000001');

        service.record('invalid-request');
        service.record('invalid-scope', { servicePrincipalId, customerId });

        expect(appended).toHaveLength(2);
        expect(appended[0]).toMatchObject({ action: 'machine.token.issuance_denied', reasonCode: 'invalid-request', origin: 'http', occurredAtMs: 10_000_000 });
        expect(appended[0]).not.toHaveProperty('actor');
        expect(appended[1]).toMatchObject({
            reasonCode: 'invalid-scope',
            actor: { kind: 'machine-principal', id: servicePrincipalId },
            scope: { customerId },
        });
    });

    it('never throws when the event cannot be built or stored', () => {
        const failingStore = createService([], () => {
            throw new Error('database is locked');
        });
        const invalid = createService([]);

        expect(() => failingStore.record('invalid-client')).not.toThrow();
        // A principal on a pre-authentication reason is rejected by the catalog and swallowed.
        expect(() =>
            invalid.record('invalid-request', {
                servicePrincipalId: parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890ac'),
                customerId: parseCustomerId('1000000001'),
            })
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

    return new RecordMachineTokenIssuanceDenialService(
        unitOfWork,
        clock,
        new CatalogMachinePrincipalAuditEventFactoryAdapter(uuidV7)
    );
};
