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

import type { AuditConfigurationKind, AuditConfigurationStatus, AuditEvent, AuditOrigin } from './AuditOutboxPort';
import type { CustomerId } from '../../domain/identifiers';
import type { UuidV7 } from '../../types/UuidV7';

export type AuthenticationConfigurationDenialReason =
    | 'actor-not-authorized'
    | 'customer-unavailable'
    | 'connection-not-configured'
    | 'invalid-command';

export type AuthenticationConfigurationAuditContext = {
    readonly origin: AuditOrigin;
    readonly actor?: AuditEvent['actor'];
    readonly correlationId?: string;
    readonly coordinationId?: UuidV7;
};

export type AuthenticationConfigurationAuditEventFactoryPort = {
    /** `subjectId` is the connection id for an approval and the customer id for an assurance policy. */
    changed(input: Readonly<{
        kind: AuditConfigurationKind;
        status: AuditConfigurationStatus;
        customerId: CustomerId;
        subjectId: string;
        occurredAtMs: number;
        context: AuthenticationConfigurationAuditContext;
    }>): AuditEvent;
    /** A denial never names the customer, the connection, an issuer or a policy payload. */
    changeDenied(input: Readonly<{
        kind: AuditConfigurationKind;
        occurredAtMs: number;
        context: AuthenticationConfigurationAuditContext;
        reasonCode: AuthenticationConfigurationDenialReason;
    }>): AuditEvent;
};
