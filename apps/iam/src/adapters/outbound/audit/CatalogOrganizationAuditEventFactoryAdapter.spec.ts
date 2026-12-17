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

import { describe, expect, it } from 'vitest';
import { isApprovedAuditEvent, isValidOrganizationStatusAuditMetadata } from '../../../application/ports/AuditEventCatalog';
import { parseUuidV7 } from '../../../types/UuidV7';
import { CatalogOrganizationAuditEventFactoryAdapter } from './CatalogOrganizationAuditEventFactoryAdapter';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';

const CUSTOMER = '1000000001';
const uuidV7 = { generate: () => parseUuidV7('018f47a2-7b3c-7def-8abc-000000000001') };
const factory = new CatalogOrganizationAuditEventFactoryAdapter(uuidV7);

describe('Organization status audit family (docs/16 §7)', () => {
    it('approves exactly the applied and rejected actions with their reasons, and no revision-stale or relationship reason', () => {
        for (const [action, reason] of [
            ['organization.customer.status_applied', 'completed'],
            ['organization.tenant.status_applied', 'completed'],
            ['organization.customer.status_application_rejected', 'schema-rejected'],
            ['organization.tenant.status_application_rejected', 'schema-rejected'],
            ['organization.tenant.status_application_rejected', 'parent-unavailable'],
        ] as const) {
            expect(isApprovedAuditEvent(action, reason), `${action} ${reason}`).toBe(true);
        }

        for (const [action, reason] of [
            ['organization.customer.status_application_rejected', 'parent-unavailable'],
            ['organization.tenant.status_application_rejected', 'revision-stale'],
            ['organization.tenant.status_application_rejected', 'relationship-invalid'],
            ['organization.customer.status_applied', 'schema-rejected'],
        ] as const) {
            expect(isApprovedAuditEvent(action, reason), `${action} ${reason}`).toBe(false);
        }
    });

    it('builds a customer and a tenant success with the system actor, concrete scope, status and revision', () => {
        expect(
            factory.statusApplied({
                entity: 'customer',
                customerId: CUSTOMER,
                resultingStatus: 'suspended',
                sourceRevision: 4,
                occurredAtMs: 10,
            })
        ).toMatchObject({
            action: 'organization.customer.status_applied',
            origin: 'organization-consumer',
            actor: { kind: 'system', id: 'organization-consumer' },
            subject: { type: 'customer', id: CUSTOMER },
            scope: { customerId: CUSTOMER },
            resultingStatus: 'suspended',
            sourceRevision: 4,
        });
        expect(
            factory.statusApplied({
                entity: 'tenant',
                customerId: CUSTOMER,
                tenantId: 'paris',
                resultingStatus: 'deleted',
                sourceRevision: 0,
                occurredAtMs: 10,
                correlationId: 'evt-1',
            })
        ).toMatchObject({
            subject: { type: 'tenant', id: 'paris' },
            scope: { customerId: CUSTOMER, tenantId: 'paris' },
            resultingStatus: 'deleted',
            sourceRevision: 0,
            correlationId: 'evt-1',
        });
    });

    it('builds rejections with neither status nor revision, and without a target when none was identified', () => {
        const unattributed = factory.applicationRejected({ reasonCode: 'schema-rejected', occurredAtMs: 10 });

        expect(unattributed).toMatchObject({
            action: 'organization.customer.status_application_rejected',
            reasonCode: 'schema-rejected',
        });
        expect(unattributed).not.toHaveProperty('subject');
        expect(unattributed).not.toHaveProperty('scope');
        expect(unattributed).not.toHaveProperty('resultingStatus');
    });

    it('refuses event shapes outside the approved family', () => {
        const base = {
            occurredAtMs: 10,
            origin: 'organization-consumer',
            actor: { kind: 'system' as const, id: 'organization-consumer' },
            action: 'organization.customer.status_applied',
            reasonCode: 'completed',
            subject: { type: 'customer', id: CUSTOMER },
            scope: { customerId: CUSTOMER },
            resultingStatus: 'active' as const,
            sourceRevision: 1,
        };
        const invalid: ReadonlyArray<Record<string, unknown>> = [
            { ...base, resultingStatus: undefined },
            { ...base, sourceRevision: undefined },
            { ...base, sourceRevision: -1 },
            { ...base, resultingStatus: 'enabled' },
            { ...base, actor: { kind: 'user', id: 'someone' } },
            { ...base, actor: undefined },
            { ...base, subject: { type: 'tenant', id: CUSTOMER } },
            { ...base, subject: { type: 'customer', id: '1000000002' } },
            { ...base, scope: { customerId: CUSTOMER, tenantId: 'paris' } },
            { ...base, scope: { kind: 'platform' } },
            { ...base, subject: undefined, scope: undefined },
            { ...base, action: 'organization.tenant.status_applied', subject: { type: 'tenant', id: 'paris' } },
            { ...base, action: 'organization.customer.status_application_rejected', reasonCode: 'schema-rejected' },
        ];

        for (const event of invalid) {
            expect(() => createCatalogAuditEvent(uuidV7, event as never), JSON.stringify(event)).toThrow(TypeError);
        }

        expect(isValidOrganizationStatusAuditMetadata({ ...base, resultingStatus: 'active' })).toBe(true);
        // The new fields belong to this family alone.
        expect(
            isValidOrganizationStatusAuditMetadata({
                action: 'iam.operator.granted',
                resultingStatus: 'active',
                sourceRevision: 1,
            } as never)
        ).toBe(false);
    });
});
