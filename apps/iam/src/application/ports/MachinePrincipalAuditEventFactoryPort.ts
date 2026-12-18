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
import type { CustomerId, MachineClientBindingId, ServicePrincipalId } from '../../domain/identifiers';
import type { UuidV7 } from '../../types/UuidV7';

export type MachinePrincipalCreationDenialReason =
    | 'actor-not-authorized'
    | 'customer-unavailable'
    | 'machine-principal-already-exists'
    | 'client-identity-already-bound'
    | 'invalid-command';

export type MachineBindingCreationDenialReason =
    | 'actor-not-authorized'
    | 'machine-principal-unavailable'
    | 'client-identity-already-bound'
    | 'active-binding-limit-reached'
    | 'invalid-command';

export type MachineBindingRetirementDenialReason = 'actor-not-authorized' | 'binding-not-found' | 'invalid-command';

export type MachinePrincipalRetirementDenialReason = 'actor-not-authorized' | 'principal-not-found' | 'invalid-command';

export type MachineTokenIssuanceDenialReason = 'invalid-request' | 'invalid-client' | 'invalid-scope' | 'invalid-target';

export type MachinePrincipalAuditContext = {
    readonly origin: AuditOrigin;
    readonly actor?: AuditEvent['actor'];
    readonly correlationId?: string;
    readonly coordinationId?: UuidV7;
};

export type MachinePrincipalAuditInput = {
    readonly servicePrincipalId: ServicePrincipalId;
    readonly customerId: CustomerId;
    readonly occurredAtMs: number;
    readonly context: MachinePrincipalAuditContext;
};

export type MachineBindingAuditInput = MachinePrincipalAuditInput & {
    readonly bindingId: MachineClientBindingId;
};

export type MachinePrincipalAuditEventFactoryPort = {
    principalCreated(input: MachinePrincipalAuditInput): AuditEvent;
    principalCreationDenied(input: Readonly<{
        occurredAtMs: number;
        context: MachinePrincipalAuditContext;
        reasonCode: MachinePrincipalCreationDenialReason;
    }>): AuditEvent;
    principalRetired(input: MachinePrincipalAuditInput): AuditEvent;
    principalRetirementDenied(input: Readonly<{
        occurredAtMs: number;
        context: MachinePrincipalAuditContext;
        reasonCode: MachinePrincipalRetirementDenialReason;
    }>): AuditEvent;
    bindingCreated(input: MachineBindingAuditInput): AuditEvent;
    bindingCreationDenied(input: Readonly<{
        servicePrincipalId: ServicePrincipalId;
        occurredAtMs: number;
        context: MachinePrincipalAuditContext;
        reasonCode: MachineBindingCreationDenialReason;
    }>): AuditEvent;
    bindingRetired(input: MachineBindingAuditInput): AuditEvent;
    bindingRetirementDenied(input: Readonly<{
        servicePrincipalId: ServicePrincipalId;
        occurredAtMs: number;
        context: MachinePrincipalAuditContext;
        reasonCode: MachineBindingRetirementDenialReason;
    }>): AuditEvent;
    /** Sampled evidence (ADR-095): principal and customer only, never the resource, scopes, token or its `jti`. */
    tokenIssued(input: Readonly<{
        occurredAtMs: number;
        principal: Readonly<{ servicePrincipalId: ServicePrincipalId; customerId: CustomerId }>;
    }>): AuditEvent;
    /** Refusal evidence carries no secret, requested scope or resource; `principal` is set only once the client is authenticated. */
    tokenIssuanceDenied(input: Readonly<{
        occurredAtMs: number;
        reasonCode: MachineTokenIssuanceDenialReason;
        principal?: Readonly<{ servicePrincipalId: ServicePrincipalId; customerId: CustomerId }>;
    }>): AuditEvent;
};
