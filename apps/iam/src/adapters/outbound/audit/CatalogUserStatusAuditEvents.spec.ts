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
import { CatalogUserIdentityAuditEventFactoryAdapter } from './CatalogUserIdentityAuditEventFactoryAdapter';
import { isValidUserStatusAuditMetadata } from '../../../application/ports/AuditEventCatalog';
import { parseUuidV7 } from '../../../types/UuidV7';

const factory = new CatalogUserIdentityAuditEventFactoryAdapter({
    generate: () => parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ab'),
});
const operator = { origin: 'internal', actor: { kind: 'platform-operator', id: 'operator-1' } } as const;

describe('User status audit events', () => {
    it('builds the reviewed shapes: the User as subject, no scope and no other field', () => {
        const suspended = factory.userSuspended({ userId: 'u-1', occurredAtMs: 1, context: operator });

        expect(suspended).toMatchObject({
            action: 'user.identity.suspended',
            reasonCode: 'completed',
            actor: { kind: 'platform-operator', id: 'operator-1' },
            subject: { type: 'user', id: 'u-1' },
        });
        expect(suspended).not.toHaveProperty('scope');
        expect(factory.userReactivated({ userId: 'u-1', occurredAtMs: 1, context: operator })).toMatchObject({
            action: 'user.identity.reactivated',
        });
        expect(
            factory.userStatusChangeDenied({ occurredAtMs: 1, context: { origin: 'internal' }, reasonCode: 'actor-not-authorized' })
        ).not.toHaveProperty('subject');
        expect(
            factory.userStatusChangeDenied({ userId: 'u-1', occurredAtMs: 1, context: operator, reasonCode: 'last-platform-operator' })
        ).toMatchObject({ subject: { type: 'user', id: 'u-1' }, reasonCode: 'last-platform-operator' });
    });

    it('refuses events outside the reviewed shapes', () => {
        const user = { type: 'user', id: 'u-1' };
        const ok = (event: Parameters<typeof isValidUserStatusAuditMetadata>[0]) => isValidUserStatusAuditMetadata(event);

        expect(ok({ action: 'user.identity.suspended', actor: operator.actor, subject: user })).toBe(true);
        expect(ok({ action: 'user.identity.reactivated', actor: { kind: 'system', id: 'provider-sync' }, subject: user })).toBe(true);
        // A success is made by the operator or the system, names a User, and carries nothing else.
        expect(ok({ action: 'user.identity.suspended', actor: { kind: 'user', id: 'u-2' }, subject: user })).toBe(false);
        expect(ok({ action: 'user.identity.suspended', subject: user })).toBe(false);
        expect(ok({ action: 'user.identity.suspended', actor: operator.actor })).toBe(false);
        expect(ok({ action: 'user.identity.suspended', actor: operator.actor, subject: { type: 'role', id: 'r' } })).toBe(false);
        expect(ok({ action: 'user.identity.suspended', actor: operator.actor, subject: user, scope: { customerId: '1000000001' } })).toBe(false);
        expect(ok({ action: 'user.identity.suspended', actor: operator.actor, subject: user, permissionId: 'crm:contact.read' })).toBe(false);
        // A denial may omit the subject but never name a non-User one.
        expect(ok({ action: 'user.identity.status_change_denied' })).toBe(true);
        expect(ok({ action: 'user.identity.status_change_denied', actor: { kind: 'machine-principal', id: 'm' } })).toBe(false);
        expect(ok({ action: 'user.identity.status_change_denied', subject: { type: 'role', id: 'r' } })).toBe(false);
        // Other families are not this validator's business.
        expect(ok({ action: 'user.identity.provisioned' })).toBe(true);
    });
});
