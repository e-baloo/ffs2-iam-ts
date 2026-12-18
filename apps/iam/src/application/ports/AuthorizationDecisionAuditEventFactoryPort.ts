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
import type { CustomerId } from '../../domain/identifiers';
import type { ScopedRbacDenialReason } from '../../domain/authorization/ScopedRbac';

/** Policy refusals only; `invalid-request` and `recent-proof-required` are never audited (ADR-095). */
export type AuthorizationDecisionDenialReason =
    | 'permission-unknown'
    | 'permission-not-approved'
    | 'membership-unavailable'
    | 'permission-not-for-audience'
    | 'tenant-unavailable'
    | 'token-scope-not-granted'
    | ScopedRbacDenialReason;

/** The refused principal: a User for a human decision, a machine principal for a machine decision. */
export type AuthorizationDecisionPrincipal =
    | Readonly<{ kind: 'user'; id: string }>
    | Readonly<{ kind: 'machine-principal'; id: string }>;

export type AuthorizationDecisionDenialAuditInput = Readonly<{
    occurredAtMs: number;
    origin: AuditOrigin;
    principal: AuthorizationDecisionPrincipal;
    customerId: CustomerId;
    permissionId: string;
    reasonCode: AuthorizationDecisionDenialReason;
}>;

export type AuthorizationDecisionAuditEventFactoryPort = {
    decisionDenied(input: AuthorizationDecisionDenialAuditInput): AuditEvent;
};
