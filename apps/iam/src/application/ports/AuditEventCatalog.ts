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

import type { AuditEvent, AuditOrigin } from './AuditOutboxPort';
import { CustomerIdSchema, MachineClientBindingIdSchema, ServicePrincipalIdSchema } from '../../domain/identifiers';
import { isValidPermissionId } from '../../domain/authorization/PermissionSelector';
import { RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE } from '../../domain/authorization/PermissionCatalogManifest';
import { SlugSchema } from '../../types/Slug';

/** Approved event families only. Additional mutation families need separate review before registration. */
export const AUDIT_EVENT_CATALOG = Object.freeze({
    'authentication.customer_selection.context_created': Object.freeze(['completed'] as const),
    'authentication.customer_selection.context_creation_denied': Object.freeze([
        'user-unavailable',
        'security-epoch-changed',
        'authentication-proof-stale',
        'invalid-command',
    ] as const),
    'authentication.customer_selection.list_denied': Object.freeze(['selection-context-unavailable'] as const),
    'authentication.customer_selection.login_denied': Object.freeze(['no-eligible-customer'] as const),
    'authentication.login_denied': Object.freeze(['identity-unavailable', 'authentication-proof-stale'] as const),
    'authentication.customer_selection.context_cancelled': Object.freeze(['completed'] as const),
    'authentication.customer_selection.context_cancellation_denied': Object.freeze([
        'selection-context-unavailable',
        'invalid-command',
    ] as const),
    'authentication.customer_selection.confirmed': Object.freeze(['completed'] as const),
    'authentication.customer_selection.confirmation_denied': Object.freeze([
        'selection-context-unavailable',
        'customer-not-eligible',
        'invalid-command',
    ] as const),
    'user.identity.provisioned': Object.freeze(['completed'] as const),
    'user.identity.provision_denied': Object.freeze([
        'actor-not-authorized',
        'user-id-already-exists',
        'external-identity-already-bound',
        'invalid-command',
    ] as const),
    'user.identity.suspended': Object.freeze(['completed', 'provider-account-disabled'] as const),
    'user.identity.reactivated': Object.freeze(['completed'] as const),
    'user.identity.status_change_denied': Object.freeze([
        'actor-not-authorized',
        'user-not-found',
        'user-unavailable',
        'last-platform-operator',
        'invalid-command',
    ] as const),
    'iam.operator.granted': Object.freeze(['completed'] as const),
    'iam.operator.revoked': Object.freeze(['completed'] as const),
    'iam.operator.change_denied': Object.freeze([
        'actor-not-authorized',
        'user-not-found',
        'user-unavailable',
        'last-platform-operator',
        'invalid-command',
    ] as const),
    'organization.customer.status_applied': Object.freeze(['completed'] as const),
    'organization.customer.status_application_rejected': Object.freeze(['schema-rejected'] as const),
    'organization.tenant.status_applied': Object.freeze(['completed'] as const),
    'organization.tenant.status_application_rejected': Object.freeze([
        'parent-unavailable',
        'quarantine-full',
        'schema-rejected',
    ] as const),
    'membership.customer.created': Object.freeze(['completed'] as const),
    'membership.customer.creation_denied': Object.freeze([
        'actor-not-authorized',
        'user-unavailable',
        'customer-unavailable',
        'membership-already-exists',
        'invalid-command',
    ] as const),
    'membership.tenant.created': Object.freeze(['completed'] as const),
    'membership.tenant.creation_denied': Object.freeze([
        'actor-not-authorized',
        'user-unavailable',
        'customer-unavailable',
        'customer-membership-unavailable',
        'tenant-unavailable',
        'tenant-membership-already-exists',
        'invalid-command',
    ] as const),
    'membership.customer.label_changed': Object.freeze(['completed'] as const),
    'membership.customer.label_change_denied': Object.freeze(['membership-not-found'] as const),
    'membership.customer.suspended': Object.freeze(['completed'] as const),
    'membership.customer.reactivated': Object.freeze(['completed'] as const),
    'membership.customer.status_change_denied': Object.freeze(['membership-not-found', 'last-administrator'] as const),
    'authentication.configuration_changed': Object.freeze(['completed'] as const),
    'authentication.configuration_change_denied': Object.freeze([
        'actor-not-authorized',
        'customer-unavailable',
        'connection-not-configured',
        'invalid-command',
    ] as const),
    'session.customer.created': Object.freeze(['completed'] as const),
    'session.customer.creation_denied': Object.freeze([
        'resolved-session-deadline-expired',
        'customer-session-creation-unavailable',
        'invalid-command',
    ] as const),
    'session.customer.revoked': Object.freeze(['completed'] as const),
    'session.customer.revocation_denied': Object.freeze(['session-not-found', 'invalid-command'] as const),
    'session.customer.logout': Object.freeze(['completed'] as const),
    'session.customer.logout_denied': Object.freeze([
        'session-not-found',
        'session-not-active',
        'invalid-command',
    ] as const),
    'session.customer.switched': Object.freeze(['completed'] as const),
    'session.customer.switch_denied': Object.freeze([
        'session-not-found',
        'target-customer-unavailable',
        'membership-unavailable',
        'invalid-command',
    ] as const),
    'session.refresh.replay_detected': Object.freeze(['refresh-credential-reuse'] as const),
    'session.operator.created': Object.freeze(['completed'] as const),
    'session.operator.creation_denied': Object.freeze([
        'identity-unavailable',
        'resolved-session-deadline-expired',
        'operator-session-creation-unavailable',
        'authentication-proof-stale',
        'invalid-command',
    ] as const),
    'session.operator.revoked': Object.freeze(['completed'] as const),
    'session.operator.logout': Object.freeze(['completed'] as const),
    'session.operator.logout_denied': Object.freeze(['session-not-found', 'session-not-active', 'invalid-command'] as const),
    'session.operator.refresh_replay_detected': Object.freeze(['refresh-credential-reuse'] as const),
    'iam.bootstrap.operator_created': Object.freeze(['completed'] as const),
    'iam.bootstrap.operator_creation_denied': Object.freeze([
        'bootstrap-already-completed',
        'bootstrap-prerequisite-unavailable',
        'invalid-command',
    ] as const),
    'iam.bootstrap.operator_role_assigned': Object.freeze(['completed'] as const),
    'iam.bootstrap.operator_role_assignment_denied': Object.freeze([
        'operator-not-found',
        'role-not-found',
        'assignment-already-exists',
        'invalid-command',
    ] as const),
    'machine.principal.created': Object.freeze(['completed'] as const),
    'machine.principal.creation_denied': Object.freeze([
        'actor-not-authorized',
        'customer-unavailable',
        'machine-principal-already-exists',
        'client-identity-already-bound',
        'invalid-command',
    ] as const),
    'machine.principal.retired': Object.freeze(['completed'] as const),
    'machine.principal.retirement_denied': Object.freeze([
        'actor-not-authorized',
        'principal-not-found',
        'invalid-command',
    ] as const),
    'machine.binding.created': Object.freeze(['completed'] as const),
    'machine.binding.creation_denied': Object.freeze([
        'actor-not-authorized',
        'machine-principal-unavailable',
        'client-identity-already-bound',
        'active-binding-limit-reached',
        'invalid-command',
    ] as const),
    'machine.binding.retired': Object.freeze(['completed'] as const),
    'machine.binding.retirement_denied': Object.freeze(['actor-not-authorized', 'binding-not-found', 'invalid-command'] as const),
    'machine.token.issuance_denied': Object.freeze([
        'invalid-request',
        'invalid-client',
        'invalid-scope',
        'invalid-target',
    ] as const),
    'machine.token.issued': Object.freeze(['completed'] as const),
    'authorization.decision_denied': Object.freeze([
        'permission-unknown',
        'permission-not-approved',
        'membership-unavailable',
        'unknown-permission',
        'ambiguous-permission',
        'permission-scope-not-allowed',
        'no-role-assignment',
        'invalid-role-assignment',
        'permission-not-in-role',
        'explicit-deny',
        'permission-not-for-audience',
        'tenant-unavailable',
        'token-scope-not-granted',
    ] as const),
    'authorization.catalog.imported': Object.freeze(['completed'] as const),
    'authorization.catalog.import_denied': Object.freeze([
        'revision-stale',
        'schema-rejected',
        'source-untrusted',
        'invalid-command',
    ] as const),
    'authorization.catalog.approved': Object.freeze(['completed'] as const),
    'authorization.catalog.approval_denied': Object.freeze([
        'catalog-not-found',
        'revision-not-imported',
        'approver-not-authorized',
        'invalid-command',
    ] as const),
    'authorization.catalog.revoked': Object.freeze(['completed'] as const),
    'authorization.catalog.revocation_denied': Object.freeze([
        'catalog-not-found',
        'approval-not-found',
        'role-references-remain',
        'operator-not-authorized',
        'invalid-command',
    ] as const),
    'authorization.role.created': Object.freeze(['completed'] as const),
    'authorization.role.creation_denied': Object.freeze([
        'role-already-exists',
        'owner-scope-unavailable',
        'actor-not-authorized',
        'invalid-command',
    ] as const),
    'authorization.role.deleted': Object.freeze(['completed'] as const),
    'authorization.role.deletion_denied': Object.freeze([
        'role-not-found',
        'actor-not-authorized',
        'invalid-command',
    ] as const),
    'authorization.role.permission_added': Object.freeze(['completed'] as const),
    'authorization.role.permission_removed': Object.freeze(['completed'] as const),
    'authorization.role.permission_change_denied': Object.freeze([
        'role-not-found',
        'permission-not-found',
        'permission-already-assigned',
        'permission-not-assigned',
        'actor-not-authorized',
        'invalid-command',
    ] as const),
    'authorization.role.assignment_created': Object.freeze(['completed'] as const),
    'authorization.role.assignment_creation_denied': Object.freeze([
        'role-not-found',
        'role-conflict',
        'principal-not-found',
        'principal-unavailable',
        'scope-unavailable',
        'assignment-already-exists',
        'actor-not-authorized',
        'invalid-command',
    ] as const),
    'authorization.role.assignment_deleted': Object.freeze(['completed'] as const),
    'authorization.role.assignment_deletion_denied': Object.freeze([
        'role-not-found',
        'last-administrator',
        'assignment-not-found',
        'actor-not-authorized',
        'invalid-command',
    ] as const),
    'authorization.role.deny_created': Object.freeze(['completed'] as const),
    'authorization.role.deny_creation_denied': Object.freeze([
        'role-not-found',
        'permission-not-found',
        'deny-already-exists',
        'actor-not-authorized',
        'invalid-command',
    ] as const),
    'authorization.role.deny_deleted': Object.freeze(['completed'] as const),
    'authorization.role.deny_deletion_denied': Object.freeze([
        'role-not-found',
        'deny-not-found',
        'actor-not-authorized',
        'invalid-command',
    ] as const),
} as const);

export type AuditAction = keyof typeof AUDIT_EVENT_CATALOG;
export type AuditReasonCode = (typeof AUDIT_EVENT_CATALOG)[AuditAction][number];

const allowedOrigins = new Set<AuditOrigin>([
    'http',
    'grpc',
    'local-bootstrap',
    'organization-consumer',
    'internal',
]);

/** Checks a runtime origin against the closed initial catalog set. */
export const isAuditOrigin = (value: string): value is AuditOrigin => allowedOrigins.has(value as AuditOrigin);

/** Checks an action/reason pair without accepting cross-action reason leakage. */
export const isApprovedAuditEvent = (action: string, reasonCode: string): boolean => {
    const reasons = Object.hasOwn(AUDIT_EVENT_CATALOG, action)
        ? AUDIT_EVENT_CATALOG[action as AuditAction]
        : undefined;

    return reasons !== undefined && (reasons as readonly string[]).includes(reasonCode);
};

/** Enforces the fixed subject/scope/link shape for the approved machine lifecycle events. */
/**
 * User status events name the User as subject and carry no scope or other explicit field. A success is made by
 * the authorized platform operator, or later by the system itself for an authoritative provider disablement;
 * a denial may omit the subject when the actor or the User could not be resolved.
 */
export const isValidUserStatusAuditMetadata = (
    event: Pick<AuditEvent, 'action' | 'actor' | 'scope' | 'subject' | 'permissionId' | 'principalKind' | 'principalId'>
): boolean => {
    const isSuccess = event.action === 'user.identity.suspended' || event.action === 'user.identity.reactivated';

    if (!isSuccess && event.action !== 'user.identity.status_change_denied') {
        return true;
    }

    const subjectIsValid =
        event.subject === undefined
            ? !isSuccess
            : event.subject.type === 'user' && event.subject.id.length > 0 && event.subject.id.length <= 128;

    return (
        subjectIsValid &&
        event.scope === undefined &&
        event.permissionId === undefined &&
        event.principalKind === undefined &&
        event.principalId === undefined &&
        (isSuccess
            ? event.actor?.kind === 'platform-operator' || event.actor?.kind === 'system'
            : isAllowedCatalogDenialActor(event.actor))
    );
};

/**
 * Platform-operator binding events name the User whose binding changed as the subject and carry no scope or other
 * explicit field. A success is made by the authorized platform operator; a denial may omit the subject when the
 * actor or the User could not be resolved.
 */
export const isValidPlatformOperatorBindingAuditMetadata = (
    event: Pick<AuditEvent, 'action' | 'actor' | 'scope' | 'subject' | 'permissionId' | 'principalKind' | 'principalId'>
): boolean => {
    const isSuccess = event.action === 'iam.operator.granted' || event.action === 'iam.operator.revoked';

    if (!isSuccess && event.action !== 'iam.operator.change_denied') {
        return true;
    }

    const subjectIsValid =
        event.subject === undefined
            ? !isSuccess
            : event.subject.type === 'user' && event.subject.id.length > 0 && event.subject.id.length <= 128;

    return (
        subjectIsValid &&
        event.scope === undefined &&
        event.permissionId === undefined &&
        event.principalKind === undefined &&
        event.principalId === undefined &&
        (isSuccess ? event.actor?.kind === 'platform-operator' : isAllowedCatalogDenialActor(event.actor))
    );
};

/**
 * Organization status application (docs/16 §7). A success names the customer or tenant whose projection actually
 * changed status, in its concrete scope, with the resulting status and the source revision that produced it; a
 * rejection names the entity only when the event identified one, and carries neither status nor revision. The
 * actor is always the system consumer; no label or display data is ever recorded.
 */
export const isValidOrganizationStatusAuditMetadata = (
    event: Pick<AuditEvent, 'action' | 'actor' | 'scope' | 'subject' | 'resultingStatus' | 'sourceRevision'>
): boolean => {
    const isCustomer = event.action.startsWith('organization.customer.');
    const isTenant = event.action.startsWith('organization.tenant.');

    if (!isCustomer && !isTenant) {
        return event.resultingStatus === undefined && event.sourceRevision === undefined;
    }

    const isSuccess = event.action.endsWith('.status_applied');
    const subject = event.subject;
    const scope = event.scope;
    const scopeIsConsistent =
        scope === undefined
            ? subject === undefined
            : !('kind' in scope) &&
              CustomerIdSchema.safeParse(scope.customerId).success &&
              (isCustomer ? scope.tenantId === undefined : scope.tenantId !== undefined);
    const subjectIsConsistent =
        subject === undefined
            ? !isSuccess
            : subject.type === (isCustomer ? 'customer' : 'tenant') &&
              scope !== undefined &&
              !('kind' in scope) &&
              subject.id === (isCustomer ? scope.customerId : scope.tenantId);

    return (
        scopeIsConsistent &&
        subjectIsConsistent &&
        (isSuccess ? scope !== undefined : true) &&
        event.actor?.kind === 'system' &&
        (isSuccess
            ? isOrganizationStatus(event.resultingStatus) &&
              Number.isSafeInteger(event.sourceRevision) &&
              (event.sourceRevision as number) >= 0
            : event.resultingStatus === undefined && event.sourceRevision === undefined)
    );
};

const isOrganizationStatus = (value: unknown): boolean => value === 'active' || value === 'suspended' || value === 'deleted';

/**
 * Authentication-configuration events (docs/16 family 5, approved 2026-12-18). A success is made by the authorized
 * platform operator and names the configuration as the subject (the connection id for an approval, the customer id
 * for an assurance policy) in the customer's scope, with its kind and the state it now has. A denial names at most the
 * kind the operator attempted, never a subject, scope, state, issuer, URL, client id, secret or policy payload.
 */
export const isValidAuthenticationConfigurationAuditMetadata = (
    event: Pick<AuditEvent, 'action' | 'actor' | 'scope' | 'subject' | 'configurationKind' | 'configurationStatus'>
): boolean => {
    const isSuccess = event.action === 'authentication.configuration_changed';

    if (!isSuccess && event.action !== 'authentication.configuration_change_denied') {
        return event.configurationKind === undefined && event.configurationStatus === undefined;
    }

    const kindIsValid =
        event.configurationKind === undefined
            ? !isSuccess
            : event.configurationKind === 'oidc-connection-approval' || event.configurationKind === 'human-assurance-policy';

    return (
        kindIsValid &&
        (isSuccess
            ? event.actor?.kind === 'platform-operator' &&
              (event.configurationStatus === 'active' || event.configurationStatus === 'revoked') &&
              event.subject?.type === 'authentication-configuration' &&
              event.subject.id.length > 0 &&
              event.subject.id.length <= 128 &&
              hasCustomerOnlyScope(event.scope)
            : event.configurationStatus === undefined &&
              event.subject === undefined &&
              event.scope === undefined &&
              isAllowedCatalogDenialActor(event.actor))
    );
};

export const isValidMachinePrincipalAuditMetadata = (
    event: Pick<AuditEvent, 'action' | 'actor' | 'machinePrincipalId' | 'reasonCode' | 'scope' | 'subject'>
): boolean => {
    switch (event.action) {
        case 'machine.token.issuance_denied':
            // Refusals before client authentication stay anonymous; scope/target refusals after it may name the resolved principal.
            return (
                event.machinePrincipalId === undefined &&
                event.subject === undefined &&
                ((event.actor === undefined && event.scope === undefined) ||
                    ((event.reasonCode === 'invalid-scope' || event.reasonCode === 'invalid-target') &&
                        event.actor?.kind === 'machine-principal' &&
                        ServicePrincipalIdSchema.safeParse(event.actor.id).success &&
                        hasCustomerOnlyScope(event.scope)))
            );
        case 'machine.token.issued':
            // Sampled evidence of an issuance for one principal: no resource, scope, token or provider identity.
            return (
                event.machinePrincipalId === undefined &&
                event.actor?.kind === 'machine-principal' &&
                ServicePrincipalIdSchema.safeParse(event.actor.id).success &&
                event.subject?.type === 'machine-principal' &&
                event.subject.id === event.actor.id &&
                hasCustomerOnlyScope(event.scope)
            );
        case 'machine.principal.created':
            return (
                event.machinePrincipalId === undefined &&
                event.subject?.type === 'machine-principal' &&
                ServicePrincipalIdSchema.safeParse(event.subject.id).success &&
                hasCustomerOnlyScope(event.scope)
            );
        case 'machine.principal.retired':
            return (
                event.machinePrincipalId === undefined &&
                event.subject?.type === 'machine-principal' &&
                ServicePrincipalIdSchema.safeParse(event.subject.id).success &&
                hasCustomerOnlyScope(event.scope)
            );
        case 'machine.principal.creation_denied':
        case 'machine.principal.retirement_denied':
            // The target is never resolved when these are raised (authority is checked first), so none is recorded.
            return event.machinePrincipalId === undefined && event.subject === undefined && event.scope === undefined;
        case 'machine.binding.created':
        case 'machine.binding.retired':
            return (
                isValidServicePrincipalId(event.machinePrincipalId) &&
                event.subject?.type === 'machine-binding' &&
                MachineClientBindingIdSchema.safeParse(event.subject.id).success &&
                hasCustomerOnlyScope(event.scope)
            );
        case 'machine.binding.creation_denied':
        case 'machine.binding.retirement_denied':
            return (
                isValidServicePrincipalId(event.machinePrincipalId) &&
                event.subject === undefined &&
                event.scope === undefined
            );
        default:
            return event.machinePrincipalId === undefined;
    }
};

const DECISION_DENIAL_MACHINE_ONLY_REASONS: ReadonlySet<string> = new Set([
    'permission-not-for-audience',
    'tenant-unavailable',
    'token-scope-not-granted',
]);

/**
 * Policy refusals of an authenticated principal (ADR-095): the actor is the User or machine principal that was
 * refused, the scope is its customer only, the `permissionId` names the refused permission, and there is no subject,
 * target, token or session. Reasons that exist for one principal kind only cannot be recorded for the other.
 */
export const isValidAuthorizationDecisionAuditMetadata = (
    event: Pick<
        AuditEvent,
        'action' | 'actor' | 'reasonCode' | 'scope' | 'subject' | 'permissionId' | 'principalKind' | 'principalId'
    >
): boolean => {
    if (event.action !== 'authorization.decision_denied') {
        return true;
    }

    const isMachine = event.actor?.kind === 'machine-principal';
    const actorIsValid =
        event.actor !== undefined &&
        event.actor.id.length > 0 &&
        event.actor.id.length <= 128 &&
        (event.actor.kind === 'user' ||
            (isMachine && ServicePrincipalIdSchema.safeParse(event.actor.id).success));

    return (
        actorIsValid &&
        event.subject === undefined &&
        event.permissionId !== undefined &&
        isValidPermissionId(event.permissionId) &&
        event.principalKind === undefined &&
        event.principalId === undefined &&
        isCustomerScope(event.scope) &&
        (isMachine || !DECISION_DENIAL_MACHINE_ONLY_REASONS.has(event.reasonCode)) &&
        (!isMachine || event.reasonCode !== 'membership-unavailable')
    );
};

/** Enforces the fixed revision, actor, subject and scope shape for catalog events. */
export const isValidPermissionCatalogAuditMetadata = (
    event: Pick<AuditEvent, 'action' | 'actor' | 'catalogRevision' | 'scope' | 'subject'>
): boolean => {
    const revisionIsValid = event.catalogRevision === undefined || isValidCatalogRevision(event.catalogRevision);

    if (!revisionIsValid) {
        return false;
    }

    switch (event.action) {
        case 'authorization.catalog.imported':
            return (
                isValidCatalogRevision(event.catalogRevision) &&
                event.actor?.kind === 'platform-operator' &&
                hasPermissionCatalogSubject(event.subject) &&
                isPlatformScope(event.scope)
            );
        case 'authorization.catalog.approved':
        case 'authorization.catalog.revoked':
            return (
                isValidCatalogRevision(event.catalogRevision) &&
                event.actor?.kind === 'platform-operator' &&
                hasPermissionCatalogSubject(event.subject) &&
                isCustomerScope(event.scope)
            );
        case 'authorization.catalog.import_denied':
            return (
                isAllowedCatalogDenialActor(event.actor) &&
                isOptionalPermissionCatalogSubject(event.subject) &&
                (event.scope === undefined || isPlatformScope(event.scope))
            );
        case 'authorization.catalog.approval_denied':
        case 'authorization.catalog.revocation_denied':
            return (
                isAllowedCatalogDenialActor(event.actor) &&
                isOptionalPermissionCatalogSubject(event.subject) &&
                (event.scope === undefined || isCustomerScope(event.scope))
            );
        default:
            return event.catalogRevision === undefined;
    }
};

/**
 * Role-management events: subject is the concrete role (its ID), the scope is the role owner's concrete scope,
 * and only the explicit fields reviewed for that action may be present. Denials may omit unresolved targets.
 */
const ROLE_EVENT_SUBJECT_TYPES: Readonly<Record<string, string>> = Object.freeze({
    'authorization.role.created': 'role',
    'authorization.role.creation_denied': 'role',
    'authorization.role.deleted': 'role',
    'authorization.role.deletion_denied': 'role',
    'authorization.role.permission_added': 'role-permission',
    'authorization.role.permission_removed': 'role-permission',
    'authorization.role.permission_change_denied': 'role-permission',
    'authorization.role.assignment_created': 'role-assignment',
    'authorization.role.assignment_creation_denied': 'role-assignment',
    'authorization.role.assignment_deleted': 'role-assignment',
    'authorization.role.assignment_deletion_denied': 'role-assignment',
    'authorization.role.deny_created': 'role-deny-rule',
    'authorization.role.deny_creation_denied': 'role-deny-rule',
    'authorization.role.deny_deleted': 'role-deny-rule',
    'authorization.role.deny_deletion_denied': 'role-deny-rule',
});

const ROLE_SUCCESS_ACTIONS: ReadonlySet<string> = new Set([
    'authorization.role.created',
    'authorization.role.deleted',
    'authorization.role.permission_added',
    'authorization.role.permission_removed',
    'authorization.role.assignment_created',
    'authorization.role.assignment_deleted',
    'authorization.role.deny_created',
    'authorization.role.deny_deleted',
]);

const ROLE_PERMISSION_ACTIONS: ReadonlySet<string> = new Set([
    'authorization.role.permission_added',
    'authorization.role.permission_removed',
    'authorization.role.permission_change_denied',
    'authorization.role.deny_created',
    'authorization.role.deny_creation_denied',
    'authorization.role.deny_deleted',
    'authorization.role.deny_deletion_denied',
]);

const ROLE_ASSIGNMENT_ACTIONS: ReadonlySet<string> = new Set([
    'authorization.role.assignment_created',
    'authorization.role.assignment_creation_denied',
    'authorization.role.assignment_deleted',
    'authorization.role.assignment_deletion_denied',
]);

export const isValidRoleManagementAuditMetadata = (
    event: Pick<AuditEvent, 'action' | 'actor' | 'scope' | 'subject' | 'permissionId' | 'principalKind' | 'principalId'>
): boolean => {
    const subjectType = Object.hasOwn(ROLE_EVENT_SUBJECT_TYPES, event.action)
        ? ROLE_EVENT_SUBJECT_TYPES[event.action]
        : undefined;

    if (subjectType === undefined) {
        // The decision-denial family carries its permission id; its own validator checks the shape.
        return (
            (event.permissionId === undefined || event.action === 'authorization.decision_denied') &&
            event.principalKind === undefined &&
            event.principalId === undefined
        );
    }

    const isSuccess = ROLE_SUCCESS_ACTIONS.has(event.action);
    const usesPermission = ROLE_PERMISSION_ACTIONS.has(event.action);
    const usesPrincipal = ROLE_ASSIGNMENT_ACTIONS.has(event.action);

    if (
        (event.permissionId !== undefined && (!usesPermission || !isValidPermissionId(event.permissionId))) ||
        (event.principalKind !== undefined && !usesPrincipal) ||
        (event.principalId !== undefined && !usesPrincipal) ||
        (event.principalKind === undefined) !== (event.principalId === undefined) ||
        (event.principalKind !== undefined && event.principalKind !== 'user' && event.principalKind !== 'machine-principal') ||
        (event.principalId !== undefined && event.principalId.length === 0)
    ) {
        return false;
    }

    // Denials may omit the target only when the role was not resolved; a resolved role always carries its scope.
    const subjectIsValid =
        event.subject === undefined
            ? !isSuccess
            : event.subject.type === subjectType && event.subject.id.length > 0 && event.subject.id.length <= 128;
    const scopeIsValid = event.subject === undefined ? event.scope === undefined : isConcreteRoleOwnerScope(event.scope);

    if (!subjectIsValid || !scopeIsValid) {
        return false;
    }

    if (isSuccess) {
        // Only adding or removing a User's assignment may also be performed by a customer administrator (ADR-059/060).
        return (
            (event.actor?.kind === 'platform-operator' ||
                ((event.action === 'authorization.role.assignment_created' ||
                    event.action === 'authorization.role.assignment_deleted') &&
                    event.actor?.kind === 'user')) &&
            (!usesPermission || event.permissionId !== undefined) &&
            (!usesPrincipal || event.principalKind !== undefined)
        );
    }

    return isAllowedCatalogDenialActor(event.actor);
};

const isConcreteRoleOwnerScope = (scope: AuditEvent['scope']): boolean =>
    scope !== undefined &&
    (isPlatformScope(scope) ||
        (!('kind' in scope) &&
            CustomerIdSchema.safeParse(scope.customerId).success &&
            (scope.tenantId === undefined || scope.tenantId.length > 0)));

const isValidServicePrincipalId = (value: string | undefined): boolean =>
    value !== undefined && ServicePrincipalIdSchema.safeParse(value).success;

const hasCustomerOnlyScope = (scope: AuditEvent['scope']): boolean =>
    scope !== undefined && !('kind' in scope) && scope.customerId.length > 0 && scope.tenantId === undefined;

const isValidCatalogRevision = (value: AuditEvent['catalogRevision']): boolean =>
    value !== undefined &&
    Object.keys(value).length === 2 &&
    Number.isSafeInteger(value.catalogVersion) &&
    value.catalogVersion >= 1 &&
    typeof value.manifestSha256 === 'string' &&
    /^[0-9a-f]{64}(?![\s\S])/.test(value.manifestSha256);

const isValidCatalogNamespace = (value: string): boolean =>
    SlugSchema.safeParse(value).success && value !== RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE;

const hasPermissionCatalogSubject = (subject: AuditEvent['subject']): boolean =>
    subject?.type === 'permission-catalog' && isValidCatalogNamespace(subject.id);

const isOptionalPermissionCatalogSubject = (subject: AuditEvent['subject']): boolean =>
    subject === undefined || hasPermissionCatalogSubject(subject);

const isAllowedCatalogDenialActor = (actor: AuditEvent['actor']): boolean =>
    actor === undefined || actor.kind === 'user' || actor.kind === 'platform-operator';

const isPlatformScope = (scope: AuditEvent['scope']): boolean =>
    scope !== undefined && 'kind' in scope && scope.kind === 'platform' && Object.keys(scope).length === 1;

const isCustomerScope = (scope: AuditEvent['scope']): boolean =>
    scope !== undefined &&
    !('kind' in scope) &&
    CustomerIdSchema.safeParse(scope.customerId).success &&
    scope.tenantId === undefined &&
    Object.keys(scope).length === 1;
