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
    | 'customer-unavailable'
    | 'machine-principal-already-exists'
    | 'client-identity-already-bound'
    | 'invalid-command';

export type MachineBindingCreationDenialReason =
    | 'machine-principal-unavailable'
    | 'client-identity-already-bound'
    | 'active-binding-limit-reached'
    | 'invalid-command';

export type MachineBindingRetirementDenialReason = 'binding-not-found' | 'invalid-command';

export interface MachinePrincipalAuditContext {
    readonly origin: AuditOrigin;
    readonly actor?: AuditEvent['actor'];
    readonly correlationId?: string;
    readonly coordinationId?: UuidV7;
}

export interface MachinePrincipalAuditInput {
    readonly servicePrincipalId: ServicePrincipalId;
    readonly customerId: CustomerId;
    readonly occurredAtMs: number;
    readonly context: MachinePrincipalAuditContext;
}

export interface MachineBindingAuditInput extends MachinePrincipalAuditInput {
    readonly bindingId: MachineClientBindingId;
}

export interface MachinePrincipalAuditEventFactoryPort {
    principalCreated(input: MachinePrincipalAuditInput): AuditEvent;
    principalCreationDenied(input: Readonly<{
        occurredAtMs: number;
        context: MachinePrincipalAuditContext;
        reasonCode: MachinePrincipalCreationDenialReason;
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
}
