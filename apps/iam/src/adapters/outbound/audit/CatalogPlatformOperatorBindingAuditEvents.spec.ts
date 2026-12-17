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
import { CatalogPlatformOperatorBindingAuditEventFactoryAdapter } from './CatalogPlatformOperatorBindingAuditEventFactoryAdapter';
import { isValidPlatformOperatorBindingAuditMetadata } from '../../../application/ports/AuditEventCatalog';
import { parseUuidV7 } from '../../../types/UuidV7';

const factory = new CatalogPlatformOperatorBindingAuditEventFactoryAdapter({
    generate: () => parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ab'),
});
const operator = { origin: 'internal', actor: { kind: 'platform-operator', id: 'operator-1' } } as const;

describe('Platform operator binding audit events', () => {
    it('builds the reviewed shapes: the User as subject, no scope and no other field', () => {
        const granted = factory.operatorGranted({ userId: 'u-1', occurredAtMs: 1, context: operator });

        expect(granted).toMatchObject({
            action: 'iam.operator.granted',
            reasonCode: 'completed',
            actor: { kind: 'platform-operator', id: 'operator-1' },
            subject: { type: 'user', id: 'u-1' },
        });
        expect(granted).not.toHaveProperty('scope');
        expect(factory.operatorRevoked({ userId: 'u-1', occurredAtMs: 1, context: operator })).toMatchObject({
            action: 'iam.operator.revoked',
        });
        expect(
            factory.operatorChangeDenied({ occurredAtMs: 1, context: { origin: 'internal' }, reasonCode: 'actor-not-authorized' })
        ).not.toHaveProperty('subject');
        expect(
            factory.operatorChangeDenied({ userId: 'u-1', occurredAtMs: 1, context: operator, reasonCode: 'last-platform-operator' })
        ).toMatchObject({ subject: { type: 'user', id: 'u-1' }, reasonCode: 'last-platform-operator' });
    });

    it('refuses events outside the reviewed shapes and reasons from other families', () => {
        const user = { type: 'user', id: 'u-1' };
        const ok = (event: Parameters<typeof isValidPlatformOperatorBindingAuditMetadata>[0]) =>
            isValidPlatformOperatorBindingAuditMetadata(event);

        expect(ok({ action: 'iam.operator.granted', actor: operator.actor, subject: user })).toBe(true);
        // A success is made by the operator alone (not the system), names a User, and carries nothing else.
        expect(ok({ action: 'iam.operator.granted', actor: { kind: 'system', id: 'sync' }, subject: user })).toBe(false);
        expect(ok({ action: 'iam.operator.revoked', subject: user })).toBe(false);
        expect(ok({ action: 'iam.operator.revoked', actor: operator.actor })).toBe(false);
        expect(ok({ action: 'iam.operator.revoked', actor: operator.actor, subject: { type: 'role', id: 'r' } })).toBe(false);
        expect(ok({ action: 'iam.operator.revoked', actor: operator.actor, subject: user, scope: { customerId: '1000000001' } })).toBe(false);
        expect(ok({ action: 'iam.operator.granted', actor: operator.actor, subject: user, permissionId: 'crm:contact.read' })).toBe(false);
        expect(ok({ action: 'iam.operator.change_denied' })).toBe(true);
        expect(ok({ action: 'iam.operator.change_denied', actor: { kind: 'machine-principal', id: 'm' } })).toBe(false);
        expect(ok({ action: 'user.identity.suspended' })).toBe(true);

        expect(() =>
            factory.operatorChangeDenied({ occurredAtMs: 1, context: operator, reasonCode: 'user-not-found-typo' as never })
        ).toThrow(TypeError);
        expect(() => factory.operatorGranted({ userId: 'u-1', occurredAtMs: 1, context: { origin: 'internal' } })).toThrow(TypeError);
    });
});
