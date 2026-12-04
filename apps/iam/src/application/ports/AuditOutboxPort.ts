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

export type AuditActorKind = 'user' | 'platform-operator' | 'machine-principal' | 'system';

/** Fixed-shape audit data; intentionally has no arbitrary metadata or credential field. */
export interface AuditEvent {
    readonly eventId: string;
    readonly schemaVersion: number;
    readonly occurredAtMs: number;
    readonly action: string;
    readonly reasonCode: string;
    readonly origin: string;
    readonly actor?: Readonly<{ kind: AuditActorKind; id: string }>;
    readonly subject?: Readonly<{ type: string; id: string }>;
    readonly scope?: Readonly<{ customerId: string; tenantId?: string }>;
    readonly correlationId?: string;
}

/** Appends required audit evidence and its outbox delivery record in the current transaction. */
export interface AuditOutboxPort {
    append(event: AuditEvent): void;
}
