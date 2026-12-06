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
import { parseCustomerId, parseTenantId } from '../../../domain/identifiers';
import { createCustomerMembership, createTenantMembership } from '../../../domain/memberships';
import { createTenantKey } from '../../../domain/organization';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { parseUuidV7 } from '../../../types/UuidV7';
import { CatalogCustomerSessionAuditEventFactoryAdapter } from './CatalogCustomerSessionAuditEventFactoryAdapter';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';
import { CatalogMembershipAuditEventFactoryAdapter } from './CatalogMembershipAuditEventFactoryAdapter';
import { CatalogUserIdentityAuditEventFactoryAdapter } from './CatalogUserIdentityAuditEventFactoryAdapter';

const eventId = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ab');
const coordinationId = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ac');
const uuidV7: UuidV7Port = { generate: vi.fn(() => eventId) };
const actor = { kind: 'platform-operator' as const, id: 'operator-1' };
const context = { origin: 'internal' as const, actor, coordinationId };

describe('approved catalog audit event factories', () => {
    it('uses the approved User/identity actions and omits attempted identifiers on denial', () => {
        const factory = new CatalogUserIdentityAuditEventFactoryAdapter(uuidV7);

        expect(
            factory.userIdentityProvisioned({
                userId: 'user-1',
                occurredAtMs: 1_000,
                context,
            })
        ).toEqual({
            eventId,
            schemaVersion: 1,
            occurredAtMs: 1_000,
            action: 'user.identity.provisioned',
            reasonCode: 'completed',
            origin: 'internal',
            actor,
            subject: { type: 'user', id: 'user-1' },
            coordinationId,
        });

        const denied = factory.userIdentityProvisioningDenied({
            userId: 'attempted-user',
            occurredAtMs: 1_001,
            context,
            reasonCode: 'external-identity-already-bound',
        });

        expect(denied).toEqual({
            eventId,
            schemaVersion: 1,
            occurredAtMs: 1_001,
            action: 'user.identity.provision_denied',
            reasonCode: 'external-identity-already-bound',
            origin: 'internal',
            actor,
            coordinationId,
        });
        expect(denied).not.toHaveProperty('subject');
    });

    it('maps customer and tenant membership outcomes to concrete subjects and scopes', () => {
        const factory = new CatalogMembershipAuditEventFactoryAdapter(uuidV7);
        const customerId = parseCustomerId('1000000001');
        const tenantId = parseTenantId('paris');
        const tenantMembership = createTenantMembership('user-1', createTenantKey(customerId, tenantId));

        expect(
            factory.membershipCreated({
                userId: 'user-1',
                customerId,
                occurredAtMs: 2_000,
                context,
                membership: createCustomerMembership('user-1', customerId, 'active'),
            })
        ).toMatchObject({
            action: 'membership.customer.created',
            reasonCode: 'completed',
            subject: { type: 'customer-membership', id: 'user-1:1000000001' },
            scope: { customerId: '1000000001' },
            coordinationId,
        });

        expect(
            factory.tenantMembershipCreated({
                userId: 'user-1',
                customerId,
                tenantId,
                occurredAtMs: 2_000,
                context,
                membership: tenantMembership,
            })
        ).toMatchObject({
            action: 'membership.tenant.created',
            reasonCode: 'completed',
            subject: { type: 'tenant-membership', id: 'user-1:1000000001:paris' },
            scope: { customerId: '1000000001', tenantId: 'paris' },
        });

        expect(
            factory.tenantMembershipDenied({
                userId: 'user-1',
                customerId,
                tenantId,
                occurredAtMs: 2_001,
                context,
                reasonCode: 'tenant-unavailable',
            })
        ).toMatchObject({
            action: 'membership.tenant.creation_denied',
            reasonCode: 'tenant-unavailable',
            subject: { type: 'tenant-membership', id: 'user-1:1000000001:paris' },
            scope: { customerId: '1000000001', tenantId: 'paris' },
        });
    });

    it('records customer-session creation without a session identifier or credential', () => {
        const factory = new CatalogCustomerSessionAuditEventFactoryAdapter(uuidV7);
        const created = factory.customerSessionCreated({
            userId: 'user-1',
            customerId: '1000000001',
            occurredAtMs: 3_000,
            context,
        });

        expect(created).toEqual({
            eventId,
            schemaVersion: 1,
            occurredAtMs: 3_000,
            action: 'session.customer.created',
            reasonCode: 'completed',
            origin: 'internal',
            actor,
            subject: { type: 'customer-session', id: 'user-1' },
            scope: { customerId: '1000000001' },
            coordinationId,
        });
        expect(JSON.stringify(created)).not.toContain('session-secret');
    });

    it('records refresh replay using the fixed IAM system actor and redacted User/customer context', () => {
        const factory = new CatalogCustomerSessionAuditEventFactoryAdapter(uuidV7);
        const replay = factory.refreshCredentialReplayDetected({
            userId: 'user-1',
            customerId: '1000000001',
            occurredAtMs: 3_100,
            context,
        });

        expect(replay).toEqual({
            eventId,
            schemaVersion: 1,
            occurredAtMs: 3_100,
            action: 'session.refresh.replay_detected',
            reasonCode: 'refresh-credential-reuse',
            origin: 'internal',
            actor: { kind: 'system', id: 'iam' },
            subject: { type: 'user', id: 'user-1' },
            scope: { customerId: '1000000001' },
            coordinationId,
        });
        expect(JSON.stringify(replay)).not.toContain('session-secret');
        expect(JSON.stringify(replay)).not.toContain('refresh-token');
    });

    it('rejects origins and reason codes outside the approved catalog', () => {
        expect(() =>
            createCatalogAuditEvent(uuidV7, {
                occurredAtMs: 1,
                action: 'user.identity.provisioned',
                reasonCode: 'completed',
                origin: 'caller-controlled',
            })
        ).toThrow('Catalog audit event is invalid.');

        expect(() =>
            createCatalogAuditEvent(uuidV7, {
                occurredAtMs: 1,
                action: 'user.identity.provisioned',
                reasonCode: 'unexpected-reason',
                origin: 'internal',
            })
        ).toThrow('Catalog audit event is invalid.');

        expect(() =>
            createCatalogAuditEvent(uuidV7, {
                occurredAtMs: 1,
                action: 'toString',
                reasonCode: 'completed',
                origin: 'internal',
            })
        ).toThrow('Catalog audit event is invalid.');
    });
});
