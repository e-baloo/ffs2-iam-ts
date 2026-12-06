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

import type { AuditEvent } from './AuditOutboxPort';

export type PlatformOperatorBootstrapDenialReason =
    | 'bootstrap-already-completed'
    | 'bootstrap-prerequisite-unavailable'
    | 'invalid-command';

export type PlatformOperatorRoleAssignmentDenialReason =
    | 'operator-not-found'
    | 'role-not-found'
    | 'assignment-already-exists'
    | 'invalid-command';

export interface PlatformOperatorBootstrapAuditInput {
    readonly occurredAtMs: number;
    /** Omitted when no verified User identity was resolved. */
    readonly userId?: string;
}

export interface PlatformOperatorBootstrapAuditEventFactoryPort {
    operatorCreated(input: PlatformOperatorBootstrapAuditInput): AuditEvent;
    operatorCreationDenied(
        input: PlatformOperatorBootstrapAuditInput & { readonly reasonCode: PlatformOperatorBootstrapDenialReason }
    ): AuditEvent;
    operatorRoleAssigned(input: PlatformOperatorBootstrapAuditInput & { readonly userId: string }): AuditEvent;
    operatorRoleAssignmentDenied(
        input: PlatformOperatorBootstrapAuditInput & {
            readonly userId?: string;
            readonly reasonCode: PlatformOperatorRoleAssignmentDenialReason;
        }
    ): AuditEvent;
}
