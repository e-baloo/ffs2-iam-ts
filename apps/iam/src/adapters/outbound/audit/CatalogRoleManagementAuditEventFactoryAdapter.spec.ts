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
import { CatalogRoleManagementAuditEventFactoryAdapter } from './CatalogRoleManagementAuditEventFactoryAdapter';
import { isValidRoleManagementAuditMetadata } from '../../../application/ports/AuditEventCatalog';
import { parseUuidV7 } from '../../../types/UuidV7';

const factory = new CatalogRoleManagementAuditEventFactoryAdapter({
    generate: () => parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ab'),
});
const operator = { origin: 'internal', actor: { kind: 'platform-operator', id: 'operator-1' } } as const;
const role = { roleId: 'role-1', scope: { customerId: '1000000001', tenantId: 'paris' } } as const;

describe('role management audit events', () => {
    it('builds the reviewed shapes: role subject, concrete owner scope and only the explicit fields', () => {
        expect(factory.roleCreated({ role, occurredAtMs: 1, context: operator })).toMatchObject({
            action: 'authorization.role.created',
            subject: { type: 'role', id: 'role-1' },
            scope: { customerId: '1000000001', tenantId: 'paris' },
        });
        expect(
            factory.roleAssignmentCreated({
                role,
                principalKind: 'machine-principal',
                principalId: 'p-1',
                occurredAtMs: 1,
                context: operator,
            })
        ).toMatchObject({ principalKind: 'machine-principal', principalId: 'p-1' });
        expect(
            factory.roleDenyCreationDenied({
                occurredAtMs: 1,
                context: { origin: 'internal' },
                reasonCode: 'invalid-command',
            })
        ).not.toHaveProperty('subject');
    });

    it('refuses events outside the reviewed shapes', () => {
        const base = { actor: operator.actor, scope: role.scope };
        const ok = (event: Parameters<typeof isValidRoleManagementAuditMetadata>[0]) =>
            isValidRoleManagementAuditMetadata(event);

        // A success must be attributed to a platform operator and carry the fields its action requires.
        expect(ok({ ...base, action: 'authorization.role.created', subject: { type: 'role', id: 'r' } })).toBe(true);
        expect(
            ok({ ...base, actor: { kind: 'user', id: 'u' }, action: 'authorization.role.created', subject: { type: 'role', id: 'r' } })
        ).toBe(false);
        expect(ok({ ...base, action: 'authorization.role.created', subject: { type: 'role-permission', id: 'r' } })).toBe(false);
        expect(ok({ ...base, action: 'authorization.role.created' })).toBe(false); // success without subject
        expect(
            ok({ ...base, action: 'authorization.role.created', subject: { type: 'role', id: 'r' }, permissionId: 'crm:contact.read' })
        ).toBe(false);
        expect(ok({ ...base, action: 'authorization.role.permission_added', subject: { type: 'role-permission', id: 'r' } })).toBe(false);
        expect(
            ok({
                ...base,
                action: 'authorization.role.permission_added',
                subject: { type: 'role-permission', id: 'r' },
                permissionId: 'CRM:Bad',
            })
        ).toBe(false);
        expect(
            ok({ ...base, action: 'authorization.role.assignment_created', subject: { type: 'role-assignment', id: 'r' } })
        ).toBe(false);
        expect(
            ok({
                ...base,
                action: 'authorization.role.assignment_created',
                subject: { type: 'role-assignment', id: 'r' },
                principalKind: 'user',
            })
        ).toBe(false); // kind without id
        expect(
            ok({
                ...base,
                action: 'authorization.role.assignment_created',
                subject: { type: 'role-assignment', id: 'r' },
                principalKind: 'user',
                principalId: 'u',
            })
        ).toBe(true);

        // Denials may omit the unresolved target, but never leave a subject without its scope or vice versa.
        expect(ok({ action: 'authorization.role.deletion_denied' })).toBe(true);
        expect(ok({ action: 'authorization.role.deletion_denied', subject: { type: 'role', id: 'r' } })).toBe(false);
        expect(ok({ action: 'authorization.role.deletion_denied', scope: role.scope })).toBe(false);
        expect(ok({ action: 'authorization.role.deletion_denied', actor: { kind: 'machine-principal', id: 'm' } })).toBe(false);

        // Other families never carry role-management fields.
        expect(ok({ action: 'session.customer.logout', permissionId: 'crm:contact.read' })).toBe(false);
        expect(ok({ action: 'session.customer.logout', principalKind: 'user', principalId: 'u' })).toBe(false);
        expect(ok({ action: 'session.customer.logout' })).toBe(true);
    });
});
