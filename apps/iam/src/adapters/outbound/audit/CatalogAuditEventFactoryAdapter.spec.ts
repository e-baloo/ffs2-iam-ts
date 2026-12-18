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
import {
    parseCustomerId,
    parseMachineClientBindingId,
    parseServicePrincipalId,
    parseTenantId,
} from '../../../domain/identifiers';
import { createCustomerMembership, createTenantMembership } from '../../../domain/memberships';
import { createTenantKey } from '../../../domain/organization';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { parseUuidV7 } from '../../../types/UuidV7';
import { CatalogCustomerSessionAuditEventFactoryAdapter } from './CatalogCustomerSessionAuditEventFactoryAdapter';
import { CatalogCustomerSelectionAuditEventFactoryAdapter } from './CatalogCustomerSelectionAuditEventFactoryAdapter';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';
import { CatalogMembershipAuditEventFactoryAdapter } from './CatalogMembershipAuditEventFactoryAdapter';
import { CatalogUserIdentityAuditEventFactoryAdapter } from './CatalogUserIdentityAuditEventFactoryAdapter';
import { CatalogAuthenticationConfigurationAuditEventFactoryAdapter } from './CatalogAuthenticationConfigurationAuditEventFactoryAdapter';
import { CatalogMachinePrincipalAuditEventFactoryAdapter } from './CatalogMachinePrincipalAuditEventFactoryAdapter';
import { CatalogPermissionCatalogAuditEventFactoryAdapter } from './CatalogPermissionCatalogAuditEventFactoryAdapter';

const eventId = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ab');
const coordinationId = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ac');
const contextId = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ad');
const catalogRevision = Object.freeze({ catalogVersion: 4, manifestSha256: 'a'.repeat(64) });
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

    it('refuses an unauthorized operator without recording any attempted user, customer or tenant', () => {
        const unauthorized = { origin: 'http' as const, actor: { kind: 'user' as const, id: 'someone' } };
        const memberships = new CatalogMembershipAuditEventFactoryAdapter(uuidV7);
        const events = [
            new CatalogUserIdentityAuditEventFactoryAdapter(uuidV7).userIdentityProvisioningDenied({
                occurredAtMs: 3_000,
                context: unauthorized,
                reasonCode: 'actor-not-authorized',
            }),
            memberships.membershipDenied({ occurredAtMs: 3_000, context: unauthorized, reasonCode: 'actor-not-authorized' }),
            memberships.tenantMembershipDenied({ occurredAtMs: 3_000, context: unauthorized, reasonCode: 'actor-not-authorized' }),
        ];

        expect(events.map(event => [event.action, event.reasonCode, event.actor?.kind, event.origin])).toEqual([
            ['user.identity.provision_denied', 'actor-not-authorized', 'user', 'http'],
            ['membership.customer.creation_denied', 'actor-not-authorized', 'user', 'http'],
            ['membership.tenant.creation_denied', 'actor-not-authorized', 'user', 'http'],
        ]);

        for (const event of events) {
            expect(event).not.toHaveProperty('subject');
            expect(event).not.toHaveProperty('scope');
        }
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

    it('records a customer switch with fixed old/new customer fields and no session credential metadata', () => {
        const factory = new CatalogCustomerSessionAuditEventFactoryAdapter(uuidV7);
        const switched = factory.customerSessionSwitched({
            userId: 'user-1',
            previousCustomerId: '1000000001',
            targetCustomerId: '1000000002',
            occurredAtMs: 3_500,
            context,
        });

        expect(switched).toEqual({
            eventId,
            schemaVersion: 1,
            occurredAtMs: 3_500,
            action: 'session.customer.switched',
            reasonCode: 'completed',
            origin: 'internal',
            actor: { kind: 'user', id: 'user-1' },
            subject: { type: 'customer-session', id: 'user-1' },
            scope: { customerId: '1000000002' },
            previousCustomerId: '1000000001',
            targetCustomerId: '1000000002',
            coordinationId,
        });
        expect(JSON.stringify(switched)).not.toMatch(/session-id|refresh|credential|cookie/i);

        const denied = factory.customerSessionSwitchDenied({
            occurredAtMs: 3_600,
            context,
            userId: 'user-1',
            reasonCode: 'target-customer-unavailable',
        });
        expect(denied).toMatchObject({
            action: 'session.customer.switch_denied',
            reasonCode: 'target-customer-unavailable',
            actor: { kind: 'user', id: 'user-1' },
            subject: { type: 'customer-session', id: 'user-1' },
        });
        expect(denied).not.toHaveProperty('scope');
        expect(denied).not.toHaveProperty('targetCustomerId');
    });

    it('records logout with a dedicated action and redacts session/token data on denial', () => {
        const factory = new CatalogCustomerSessionAuditEventFactoryAdapter(uuidV7);
        const loggedOut = factory.customerSessionLoggedOut({
            userId: 'user-1',
            customerId: '1000000001',
            occurredAtMs: 3_700,
            context,
        });

        expect(loggedOut).toEqual({
            eventId,
            schemaVersion: 1,
            occurredAtMs: 3_700,
            action: 'session.customer.logout',
            reasonCode: 'completed',
            origin: 'internal',
            actor: { kind: 'user', id: 'user-1' },
            subject: { type: 'customer-session', id: 'user-1' },
            scope: { customerId: '1000000001' },
            coordinationId,
        });

        const unauthenticated = factory.customerSessionLogoutDenied({
            occurredAtMs: 3_800,
            context: { origin: 'internal' },
            reasonCode: 'session-not-found',
        });
        expect(unauthenticated).toMatchObject({
            action: 'session.customer.logout_denied',
            reasonCode: 'session-not-found',
        });
        expect(unauthenticated).not.toHaveProperty('actor');
        expect(unauthenticated).not.toHaveProperty('subject');
        expect(unauthenticated).not.toHaveProperty('scope');

        const inactive = factory.customerSessionLogoutDenied({
            occurredAtMs: 3_900,
            context,
            userId: 'user-1',
            customerId: '1000000001',
            reasonCode: 'session-not-active',
        });
        expect(inactive).toMatchObject({
            action: 'session.customer.logout_denied',
            reasonCode: 'session-not-active',
            actor: { kind: 'user', id: 'user-1' },
            subject: { type: 'customer-session', id: 'user-1' },
            scope: { customerId: '1000000001' },
        });
        expect(JSON.stringify([loggedOut, unauthenticated, inactive])).not.toMatch(/access-token|session-id|credential/i);
    });

    it('records customer-selection context creation, cancellation and confirmation with a non-secret context ID', () => {
        const factory = new CatalogCustomerSelectionAuditEventFactoryAdapter(uuidV7);
        const selectionContext = {
            userId: 'user-1',
            contextId,
            occurredAtMs: 2_500,
            context: { origin: 'http' as const, coordinationId, correlationId: 'correlation-1' },
        };

        expect(factory.contextCreated(selectionContext)).toEqual({
            eventId,
            schemaVersion: 1,
            occurredAtMs: 2_500,
            action: 'authentication.customer_selection.context_created',
            reasonCode: 'completed',
            origin: 'http',
            actor: { kind: 'user', id: 'user-1' },
            subject: { type: 'customer-selection-context', id: contextId },
            correlationId: 'correlation-1',
            coordinationId,
        });

        expect(factory.contextCancelled({ ...selectionContext, occurredAtMs: 2_600 })).toMatchObject({
            action: 'authentication.customer_selection.context_cancelled',
            reasonCode: 'completed',
            actor: { kind: 'user', id: 'user-1' },
            subject: { type: 'customer-selection-context', id: contextId },
        });

        expect(factory.confirmed({
            ...selectionContext,
            occurredAtMs: 2_700,
            customerId: parseCustomerId('1000000001'),
        })).toMatchObject({
            action: 'authentication.customer_selection.confirmed',
            reasonCode: 'completed',
            actor: { kind: 'user', id: 'user-1' },
            subject: { type: 'customer-selection-context', id: contextId },
            scope: { customerId: '1000000001' },
        });
    });

    it('redacts unresolved selection denials and records the one-time empty-login outcome', () => {
        const factory = new CatalogCustomerSelectionAuditEventFactoryAdapter(uuidV7);
        const auditContext = { origin: 'http' as const };
        const creationDenied = factory.contextCreationDenied({
            occurredAtMs: 2_800,
            context: auditContext,
            reasonCode: 'user-unavailable',
        });

        expect(creationDenied).toMatchObject({
            action: 'authentication.customer_selection.context_creation_denied',
            reasonCode: 'user-unavailable',
            actor: { kind: 'system', id: 'iam' },
        });
        expect(creationDenied).not.toHaveProperty('subject');

        const knownUserCreationDenied = factory.contextCreationDenied({
            occurredAtMs: 2_850,
            context: auditContext,
            userId: 'user-1',
            reasonCode: 'security-epoch-changed',
        });
        expect(knownUserCreationDenied).toMatchObject({
            reasonCode: 'security-epoch-changed',
            actor: { kind: 'user', id: 'user-1' },
        });
        expect(knownUserCreationDenied).not.toHaveProperty('subject');

        const listDenied = factory.listDenied({
            occurredAtMs: 2_900,
            context: auditContext,
            reasonCode: 'selection-context-unavailable',
        });
        expect(listDenied).toMatchObject({
            action: 'authentication.customer_selection.list_denied',
            actor: { kind: 'system', id: 'iam' },
        });
        expect(listDenied).not.toHaveProperty('subject');

        const cancellationDenied = factory.contextCancellationDenied({
            occurredAtMs: 2_950,
            context: auditContext,
            reasonCode: 'selection-context-unavailable',
        });
        expect(cancellationDenied).toMatchObject({
            action: 'authentication.customer_selection.context_cancellation_denied',
            actor: { kind: 'system', id: 'iam' },
        });
        expect(cancellationDenied).not.toHaveProperty('subject');

        expect(
            factory.loginDenied({
                occurredAtMs: 3_000,
                context: auditContext,
                userId: 'user-1',
                reasonCode: 'no-eligible-customer',
            })
        ).toMatchObject({
            action: 'authentication.customer_selection.login_denied',
            reasonCode: 'no-eligible-customer',
            actor: { kind: 'user', id: 'user-1' },
            subject: { type: 'user', id: 'user-1' },
        });

        const invalidConfirmation = factory.confirmationDenied({
            occurredAtMs: 3_100,
            context: auditContext,
            userId: 'user-1',
            contextId,
            reasonCode: 'customer-not-eligible',
        });
        expect(invalidConfirmation).toMatchObject({
            action: 'authentication.customer_selection.confirmation_denied',
            reasonCode: 'customer-not-eligible',
            actor: { kind: 'user', id: 'user-1' },
            subject: { type: 'customer-selection-context', id: contextId },
        });
        expect(invalidConfirmation).not.toHaveProperty('scope');
        expect(JSON.stringify([creationDenied, listDenied, cancellationDenied, invalidConfirmation])).not.toMatch(
            /ticket|browser.binding|digest|issuer|subject-token/i
        );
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

    it('records machine principal and binding lifecycle with fixed linkage and no provider identity values', () => {
        const factory = new CatalogMachinePrincipalAuditEventFactoryAdapter(uuidV7);
        const servicePrincipalId = parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890ae');
        const bindingId = parseMachineClientBindingId('018f47a2-7b3c-7def-8abc-1234567890af');
        const customerId = parseCustomerId('1000000001');
        const principalInput = { servicePrincipalId, customerId, occurredAtMs: 4_000, context };

        expect(factory.principalCreated(principalInput)).toEqual({
            eventId,
            schemaVersion: 1,
            occurredAtMs: 4_000,
            action: 'machine.principal.created',
            reasonCode: 'completed',
            origin: 'internal',
            actor,
            subject: { type: 'machine-principal', id: servicePrincipalId },
            scope: { customerId },
            coordinationId,
        });

        const principalDenied = factory.principalCreationDenied({
            occurredAtMs: 4_001,
            context,
            reasonCode: 'client-identity-already-bound',
        });
        expect(principalDenied).toMatchObject({
            action: 'machine.principal.creation_denied',
            reasonCode: 'client-identity-already-bound',
            actor,
        });
        expect(principalDenied).not.toHaveProperty('subject');
        expect(principalDenied).not.toHaveProperty('scope');

        const bindingInput = { ...principalInput, bindingId };
        expect(factory.bindingCreated(bindingInput)).toMatchObject({
            action: 'machine.binding.created',
            reasonCode: 'completed',
            subject: { type: 'machine-binding', id: bindingId },
            scope: { customerId },
            machinePrincipalId: servicePrincipalId,
        });
        expect(factory.bindingRetired({ ...bindingInput, occurredAtMs: 4_002 })).toMatchObject({
            action: 'machine.binding.retired',
            reasonCode: 'completed',
            subject: { type: 'machine-binding', id: bindingId },
            machinePrincipalId: servicePrincipalId,
        });

        const bindingDenied = factory.bindingCreationDenied({
            servicePrincipalId,
            occurredAtMs: 4_003,
            context,
            reasonCode: 'active-binding-limit-reached',
        });
        expect(bindingDenied).toMatchObject({
            action: 'machine.binding.creation_denied',
            reasonCode: 'active-binding-limit-reached',
            machinePrincipalId: servicePrincipalId,
        });
        expect(bindingDenied).not.toHaveProperty('subject');
        expect(bindingDenied).not.toHaveProperty('scope');

        const retirementDenied = factory.bindingRetirementDenied({
            servicePrincipalId,
            occurredAtMs: 4_004,
            context,
            reasonCode: 'binding-not-found',
        });
        expect(retirementDenied).toMatchObject({
            action: 'machine.binding.retirement_denied',
            reasonCode: 'binding-not-found',
            machinePrincipalId: servicePrincipalId,
        });
        expect(retirementDenied).not.toHaveProperty('subject');

        // Principal retirement (ADR-096): the success names the principal and its customer, a denial names no target.
        expect(factory.principalRetired({ ...principalInput, occurredAtMs: 4_004 })).toEqual({
            eventId,
            schemaVersion: 1,
            occurredAtMs: 4_004,
            action: 'machine.principal.retired',
            reasonCode: 'completed',
            origin: 'internal',
            actor,
            subject: { type: 'machine-principal', id: servicePrincipalId },
            scope: { customerId },
            coordinationId,
        });
        const principalRetirementDenied = factory.principalRetirementDenied({
            occurredAtMs: 4_004,
            context,
            reasonCode: 'principal-not-found',
        });
        expect(principalRetirementDenied).toMatchObject({
            action: 'machine.principal.retirement_denied',
            reasonCode: 'principal-not-found',
            actor,
        });
        expect(principalRetirementDenied).not.toHaveProperty('subject');
        expect(principalRetirementDenied).not.toHaveProperty('scope');
        expect(principalRetirementDenied).not.toHaveProperty('machinePrincipalId');
        expect(() =>
            factory.principalRetirementDenied({ occurredAtMs: 1, context, reasonCode: 'binding-not-found' as never })
        ).toThrow(TypeError);

        expect(JSON.stringify([principalDenied, bindingDenied, retirementDenied])).not.toMatch(
            /issuer|clientIdentifier|client-secret|bearer-token/i
        );

        // Token issuance refusals: anonymous before client authentication, principal and customer after it.
        const anonymous = factory.tokenIssuanceDenied({ occurredAtMs: 4_005, reasonCode: 'invalid-client' });
        expect(anonymous).toEqual({
            eventId,
            schemaVersion: 1,
            occurredAtMs: 4_005,
            action: 'machine.token.issuance_denied',
            reasonCode: 'invalid-client',
            origin: 'http',
        });

        const identified = factory.tokenIssuanceDenied({
            occurredAtMs: 4_006,
            reasonCode: 'invalid-scope',
            principal: { servicePrincipalId, customerId },
        });
        expect(identified).toMatchObject({
            action: 'machine.token.issuance_denied',
            reasonCode: 'invalid-scope',
            actor: { kind: 'machine-principal', id: servicePrincipalId },
            scope: { customerId },
        });
        expect(identified).not.toHaveProperty('subject');
        expect(identified).not.toHaveProperty('machinePrincipalId');

        // A principal cannot be attached to a refusal that happens before authentication.
        expect(() =>
            factory.tokenIssuanceDenied({
                occurredAtMs: 4_007,
                reasonCode: 'invalid-request',
                principal: { servicePrincipalId, customerId },
            })
        ).toThrow('Catalog audit event is invalid.');
        expect(() =>
            factory.tokenIssuanceDenied({ occurredAtMs: 4_007, reasonCode: 'unknown' as never })
        ).toThrow('Catalog audit event is invalid.');
    });

    it('records catalog import and customer approval with fixed revision metadata and no manifest contents', () => {
        const factory = new CatalogPermissionCatalogAuditEventFactoryAdapter(uuidV7);
        const customerId = parseCustomerId('1000000001');

        expect(factory.catalogImported({
            catalogNamespace: 'orders',
            revision: catalogRevision,
            occurredAtMs: 5_000,
            context,
        })).toEqual({
            eventId,
            schemaVersion: 1,
            occurredAtMs: 5_000,
            action: 'authorization.catalog.imported',
            reasonCode: 'completed',
            origin: 'internal',
            actor,
            subject: { type: 'permission-catalog', id: 'orders' },
            scope: { kind: 'platform' },
            catalogRevision,
            coordinationId,
        });

        expect(factory.catalogApproved({
            catalogNamespace: 'orders',
            customerId,
            revision: catalogRevision,
            occurredAtMs: 5_001,
            context,
        })).toMatchObject({
            action: 'authorization.catalog.approved',
            reasonCode: 'completed',
            actor,
            subject: { type: 'permission-catalog', id: 'orders' },
            scope: { customerId: '1000000001' },
            catalogRevision,
        });

        const denied = factory.catalogImportDenied({
            occurredAtMs: 5_002,
            context,
            reasonCode: 'schema-rejected',
        });
        expect(denied).toMatchObject({
            action: 'authorization.catalog.import_denied',
            reasonCode: 'schema-rejected',
            actor,
        });
        expect(denied).not.toHaveProperty('subject');
        expect(denied).not.toHaveProperty('scope');
        expect(JSON.stringify(denied)).not.toContain('manifest');
    });

    it('records authentication configuration changes with kind, target and state, and refuses anything else', () => {
        const factory = new CatalogAuthenticationConfigurationAuditEventFactoryAdapter(uuidV7);
        const changed = factory.changed({
            kind: 'oidc-connection-approval',
            status: 'revoked',
            customerId: parseCustomerId('1000000001'),
            subjectId: 'keycloak-human',
            occurredAtMs: 4_000,
            context: { origin: 'http', actor },
        });
        const denied = factory.changeDenied({
            kind: 'human-assurance-policy',
            occurredAtMs: 4_000,
            context: { origin: 'http', actor },
            reasonCode: 'customer-unavailable',
        });

        expect(changed).toMatchObject({
            action: 'authentication.configuration_changed',
            reasonCode: 'completed',
            subject: { type: 'authentication-configuration', id: 'keycloak-human' },
            scope: { customerId: '1000000001' },
            configurationKind: 'oidc-connection-approval',
            configurationStatus: 'revoked',
        });
        expect(denied).toMatchObject({
            action: 'authentication.configuration_change_denied',
            reasonCode: 'customer-unavailable',
            configurationKind: 'human-assurance-policy',
        });
        expect(denied).not.toHaveProperty('subject');
        expect(denied).not.toHaveProperty('scope');
        expect(denied).not.toHaveProperty('configurationStatus');

        const build = (input: Record<string, unknown>) => createCatalogAuditEvent(uuidV7, input as never);
        const base: Record<string, unknown> = {
            occurredAtMs: 1,
            action: 'authentication.configuration_changed',
            reasonCode: 'completed',
            origin: 'http',
            actor,
            subject: { type: 'authentication-configuration', id: 'keycloak-human' },
            scope: { customerId: '1000000001' },
            configurationKind: 'oidc-connection-approval',
            configurationStatus: 'active',
        };

        expect(() => build(base)).not.toThrow();

        for (const broken of [
            { configurationKind: 'other' },
            { configurationKind: undefined },
            { configurationStatus: 'suspended' },
            { configurationStatus: undefined },
            { subject: undefined },
            { subject: { type: 'user', id: 'keycloak-human' } },
            { scope: undefined },
            { actor: { kind: 'user' as const, id: 'someone' } },
            { actor: undefined },
        ]) {
            expect(() => build({ ...base, ...broken }), JSON.stringify(broken)).toThrow('Catalog audit event is invalid.');
        }

        // A denial carries no target or state, and no other action may carry these fields at all.
        expect(() =>
            build({ ...base, action: 'authentication.configuration_change_denied', reasonCode: 'invalid-command' })
        ).toThrow('Catalog audit event is invalid.');
        expect(() =>
            build({
                occurredAtMs: 1,
                action: 'user.identity.provisioned',
                reasonCode: 'completed',
                origin: 'internal',
                configurationKind: 'oidc-connection-approval',
            })
        ).toThrow('Catalog audit event is invalid.');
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

        expect(() =>
            createCatalogAuditEvent(uuidV7, {
                occurredAtMs: 1,
                action: 'machine.binding.created',
                reasonCode: 'completed',
                origin: 'internal',
                subject: {
                    type: 'machine-binding',
                    id: '018f47a2-7b3c-7def-8abc-1234567890af',
                },
                scope: { customerId: '1000000001' },
                machinePrincipalId: 'not-a-service-principal-id',
            })
        ).toThrow('Catalog audit event is invalid.');
    });
});
