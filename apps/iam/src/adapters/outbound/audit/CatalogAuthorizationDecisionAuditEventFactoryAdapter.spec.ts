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
import type { AuthorizationDecisionDenialAuditInput } from '../../../application/ports/AuthorizationDecisionAuditEventFactoryPort';
import { parseCustomerId, parseServicePrincipalId } from '../../../domain/identifiers';
import { parseUuidV7 } from '../../../types/UuidV7';
import { SqliteAuditOutboxAdapter } from '../sqlite/SqliteAuditOutboxAdapter';
import { CatalogAuthorizationDecisionAuditEventFactoryAdapter } from './CatalogAuthorizationDecisionAuditEventFactoryAdapter';
import { CatalogMachinePrincipalAuditEventFactoryAdapter } from './CatalogMachinePrincipalAuditEventFactoryAdapter';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';

const uuidV7 = { generate: () => parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890b0') };
const customerId = parseCustomerId('1000000001');
const servicePrincipalId = parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890d1');
const user: AuthorizationDecisionDenialAuditInput = {
    occurredAtMs: 1_000,
    origin: 'http',
    principal: { kind: 'user', id: 'user-1' },
    customerId,
    permissionId: 'billing.invoice.read',
    reasonCode: 'explicit-deny',
};
const machine: AuthorizationDecisionDenialAuditInput = {
    ...user,
    principal: { kind: 'machine-principal', id: servicePrincipalId },
    reasonCode: 'token-scope-not-granted',
};
const factory = new CatalogAuthorizationDecisionAuditEventFactoryAdapter(uuidV7);

describe('authorization.decision_denied catalog shape', () => {
    it('accepts a refused user and a refused machine principal', () => {
        expect(factory.decisionDenied(user)).toMatchObject({ action: 'authorization.decision_denied', reasonCode: 'explicit-deny' });
        expect(factory.decisionDenied(machine)).toMatchObject({ actor: { kind: 'machine-principal', id: servicePrincipalId } });
    });

    it('keeps the principal-specific reasons on their own principal kind', () => {
        expect(() => factory.decisionDenied({ ...user, reasonCode: 'token-scope-not-granted' })).toThrow(TypeError);
        expect(() => factory.decisionDenied({ ...user, reasonCode: 'tenant-unavailable' })).toThrow(TypeError);
        expect(() => factory.decisionDenied({ ...user, reasonCode: 'permission-not-for-audience' })).toThrow(TypeError);
        expect(() => factory.decisionDenied({ ...machine, reasonCode: 'membership-unavailable' })).toThrow(TypeError);
    });

    it('rejects reasons outside the policy refusals', () => {
        expect(() => factory.decisionDenied({ ...user, reasonCode: 'invalid-request' as never })).toThrow(TypeError);
        expect(() => factory.decisionDenied({ ...user, reasonCode: 'recent-proof-required' as never })).toThrow(TypeError);
    });

    it('requires a valid permission id, a customer-only scope and a well-formed machine actor', () => {
        expect(() => factory.decisionDenied({ ...user, permissionId: 'billing.*' })).toThrow(TypeError);
        expect(() => factory.decisionDenied({ ...machine, principal: { kind: 'machine-principal', id: 'not-an-id' } })).toThrow(TypeError);
        expect(() =>
            createCatalogAuditEvent(uuidV7, {
                occurredAtMs: 1,
                action: 'authorization.decision_denied',
                reasonCode: 'explicit-deny',
                origin: 'http',
                actor: { kind: 'user', id: 'user-1' },
                scope: { customerId, tenantId: 'paris' as never },
                permissionId: 'billing.invoice.read',
            })
        ).toThrow(TypeError);
        expect(() =>
            createCatalogAuditEvent(uuidV7, {
                occurredAtMs: 1,
                action: 'authorization.decision_denied',
                reasonCode: 'explicit-deny',
                origin: 'http',
                actor: { kind: 'user', id: 'user-1' },
                subject: { type: 'user', id: 'user-1' },
                scope: { customerId },
                permissionId: 'billing.invoice.read',
            })
        ).toThrow(TypeError);
        expect(() =>
            createCatalogAuditEvent(uuidV7, {
                occurredAtMs: 1,
                action: 'authorization.decision_denied',
                reasonCode: 'explicit-deny',
                origin: 'http',
                actor: { kind: 'platform-operator', id: 'op-1' },
                scope: { customerId },
                permissionId: 'billing.invoice.read',
            })
        ).toThrow(TypeError);
    });

    it('lets no other action carry a permission id', () => {
        expect(() =>
            createCatalogAuditEvent(uuidV7, {
                occurredAtMs: 1,
                action: 'machine.token.issued',
                reasonCode: 'completed',
                origin: 'http',
                actor: { kind: 'machine-principal', id: servicePrincipalId },
                subject: { type: 'machine-principal', id: servicePrincipalId },
                scope: { customerId },
                permissionId: 'billing.invoice.read',
            })
        ).toThrow(TypeError);
    });

    it('stores nothing the factory would refuse: the SQLite adapter validates the same shape', () => {
        const append = (event: unknown) => new SqliteAuditOutboxAdapter({} as never).append(event as never);
        const valid = factory.decisionDenied(user);

        expect(() => append({ ...valid, subject: { type: 'user', id: 'user-1' } })).toThrow(TypeError);
        expect(() => append({ ...valid, reasonCode: 'token-scope-not-granted' })).toThrow(TypeError);
        expect(() => append({ ...valid, permissionId: undefined })).toThrow(TypeError);
    });
});

describe('machine.token.issued catalog shape', () => {
    const machines = new CatalogMachinePrincipalAuditEventFactoryAdapter(uuidV7);

    it('names the principal as actor and subject with a customer-only scope', () => {
        expect(machines.tokenIssued({ occurredAtMs: 1, principal: { servicePrincipalId, customerId } })).toMatchObject({
            action: 'machine.token.issued',
            reasonCode: 'completed',
            actor: { kind: 'machine-principal', id: servicePrincipalId },
            subject: { type: 'machine-principal', id: servicePrincipalId },
            scope: { customerId },
        });
    });

    it('rejects an anonymous event, a different subject or a tenant scope', () => {
        const base = {
            occurredAtMs: 1,
            action: 'machine.token.issued',
            reasonCode: 'completed',
            origin: 'http' as const,
        };
        const other = parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890d2');

        expect(() => createCatalogAuditEvent(uuidV7, base)).toThrow(TypeError);
        expect(() =>
            createCatalogAuditEvent(uuidV7, {
                ...base,
                actor: { kind: 'machine-principal', id: servicePrincipalId },
                subject: { type: 'machine-principal', id: other },
                scope: { customerId },
            })
        ).toThrow(TypeError);
        expect(() =>
            createCatalogAuditEvent(uuidV7, {
                ...base,
                actor: { kind: 'machine-principal', id: servicePrincipalId },
                subject: { type: 'machine-principal', id: servicePrincipalId },
                scope: { customerId, tenantId: 'paris' as never },
            })
        ).toThrow(TypeError);
    });
});
