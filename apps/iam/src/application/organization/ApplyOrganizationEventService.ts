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

import { executeAuditedCommand, IamCommandDenied } from '../commands/executeAuditedCommand';
import type { AuditEvent } from '../ports/AuditOutboxPort';
import type { ClockPort } from '../ports/ClockPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type {
    OrganizationAuditEventFactoryPort,
    OrganizationRejectionAuditInput,
} from '../ports/OrganizationAuditEventFactoryPort';
import { CustomerIdSchema, TenantIdSchema } from '../../domain/identifiers';
import type { CustomerId, TenantId } from '../../domain/identifiers';
import type { OrganizationStatus } from '../../domain/organization';

export type ApplyOrganizationEventCommand = Readonly<{
    /**
     * Untrusted event body: one customer or tenant at one source revision, exactly
     * `{eventId, entity, customerId, [tenantId], sourceRevision, status, label}`. Deletion is `status: 'deleted'`.
     * Source authentication belongs to the transport that calls this; nothing in the body names the source.
     */
    event: unknown;
}>;

export type OrganizationEventResult =
    /** A new projection row was created. */
    | 'created'
    /** The status changed (audited). */
    | 'status-changed'
    /** Only the label or the stored revision advanced; no security transition, so nothing is audited. */
    | 'updated'
    /** Not newer than the stored (or already quarantined) revision: an idempotent no-op. */
    | 'stale'
    /** The entity is deleted; a tombstone is never revived by any later event. */
    | 'tombstoned'
    /** A tenant whose customer is not projected yet, held in quarantine (audited as `parent-unavailable`). */
    | 'quarantined';

export type OrganizationEventOutcome = Readonly<{
    entity: 'customer' | 'tenant';
    customerId: string;
    tenantId?: string;
    result: OrganizationEventResult;
    /** Quarantined tenant events applied because this customer was just created. */
    releasedTenantCount: number;
}>;

type Target = Readonly<{ entity: 'customer' | 'tenant'; customerId: string; tenantId?: string }>;

type ValidEvent = Readonly<{
    eventId: string;
    entity: 'customer' | 'tenant';
    customerId: CustomerId;
    tenantId?: TenantId;
    sourceRevision: number;
    status: OrganizationStatus;
    label: string;
}>;

type Parsed =
    | Readonly<{ status: 'valid'; event: ValidEvent }>
    | Readonly<{ status: 'rejected'; rejection: OrganizationRejectionAuditInput }>;

const STATUSES: ReadonlySet<unknown> = new Set(['active', 'suspended', 'deleted']);
const MAX_LABEL_LENGTH = 200;
const MAX_EVENT_ID_LENGTH = 128;

/**
 * Applies one Organization source event to the local customer/tenant projection (docs/04 "Organization event
 * ingestion"), in a single transaction with its audit evidence. Only a revision strictly newer than the stored one
 * is applied; an older or repeated event is a silent, unaudited no-op. A deleted entity is a tombstone that no
 * later event revives, and identifiers and parent attachment never change. A tenant whose customer is not
 * projected is quarantined, not projected, and is applied in the same transaction as the customer's creation; the
 * quarantine is bounded (ADR-097), and a tenant that would exceed a bound is rejected and audited, never evicting another. Only
 * a committed status transition (including creation) and a rejection are audited; a label-only change is not.
 * Unknown status values and malformed events are rejected, never read as `active`.
 */
export class ApplyOrganizationEventService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly clock: ClockPort,
        private readonly auditEvents: OrganizationAuditEventFactoryPort
    ) {}

    execute(command: ApplyOrganizationEventCommand) {
        return executeAuditedCommand<IamTransactionPort, OrganizationEventOutcome>(this.unitOfWork, transaction => {
            const nowMs = this.readNowMs();
            const parsed = parseEvent(command?.event, nowMs);

            if (parsed.status === 'rejected') {
                throw new IamCommandDenied(parsed.rejection.reasonCode, this.auditEvents.applicationRejected(parsed.rejection));
            }

            const { event } = parsed;
            const audit: AuditEvent[] = [];
            const outcome =
                event.entity === 'customer'
                    ? this.applyCustomer(transaction, event, nowMs, audit)
                    : this.applyTenant(transaction, event, nowMs, audit);

            return { value: Object.freeze(outcome), auditEvents: Object.freeze(audit) };
        });
    }

    private applyCustomer(
        transaction: IamTransactionPort,
        event: ValidEvent,
        nowMs: number,
        audit: AuditEvent[]
    ): OrganizationEventOutcome {
        const base = { entity: 'customer' as const, customerId: event.customerId };
        const stored = transaction.organizationProjection.findCustomer(event.customerId);
        const decision = decide(stored, event);

        if (decision === 'stale' || decision === 'tombstoned') {
            return { ...base, result: decision, releasedTenantCount: 0 };
        }

        transaction.organizationProjection.saveCustomer({
            customerId: event.customerId,
            label: event.label,
            status: event.status,
            sourceRevision: event.sourceRevision,
            updatedAtMs: nowMs,
        });

        if (decision !== 'updated') {
            audit.push(this.statusApplied(event, nowMs));
        }

        let released = 0;

        if (decision === 'created') {
            // Tenants waiting for this customer join the projection now, atomically with it.
            for (const waiting of transaction.organizationProjection.takeQuarantinedTenants(event.customerId)) {
                this.applyTenantState(
                    transaction,
                    {
                        eventId: waiting.eventId,
                        entity: 'tenant',
                        customerId: event.customerId,
                        tenantId: waiting.tenantId,
                        sourceRevision: waiting.sourceRevision,
                        status: waiting.status,
                        label: waiting.label,
                    },
                    nowMs,
                    audit
                );
                released += 1;
            }
        }

        return { ...base, result: decision, releasedTenantCount: released };
    }

    private applyTenant(
        transaction: IamTransactionPort,
        event: ValidEvent,
        nowMs: number,
        audit: AuditEvent[]
    ): OrganizationEventOutcome {
        const base = { entity: 'tenant' as const, customerId: event.customerId, tenantId: event.tenantId! };

        if (transaction.organizationProjection.findCustomer(event.customerId) === undefined) {
            const stored = transaction.organizationProjection.quarantineTenant({
                customerId: event.customerId,
                tenantId: event.tenantId!,
                eventId: event.eventId,
                label: event.label,
                status: event.status,
                sourceRevision: event.sourceRevision,
                receivedAtMs: nowMs,
            });

            if (stored === 'stale') {
                return { ...base, result: 'stale', releasedTenantCount: 0 };
            }

            if (stored === 'full') {
                // Rolled back and audited as a rejection: nothing is evicted, so the source can replay it later.
                throw new IamCommandDenied(
                    'quarantine-full',
                    this.auditEvents.applicationRejected({
                        target: { entity: 'tenant', customerId: event.customerId, tenantId: event.tenantId! },
                        reasonCode: 'quarantine-full',
                        occurredAtMs: nowMs,
                        correlationId: event.eventId,
                    })
                );
            }

            audit.push(
                this.auditEvents.applicationRejected({
                    target: { entity: 'tenant', customerId: event.customerId, tenantId: event.tenantId! },
                    reasonCode: 'parent-unavailable',
                    occurredAtMs: nowMs,
                    correlationId: event.eventId,
                })
            );

            return { ...base, result: 'quarantined', releasedTenantCount: 0 };
        }

        return { ...base, result: this.applyTenantState(transaction, event, nowMs, audit), releasedTenantCount: 0 };
    }

    private applyTenantState(
        transaction: IamTransactionPort,
        event: ValidEvent,
        nowMs: number,
        audit: AuditEvent[]
    ): 'created' | 'status-changed' | 'updated' | 'stale' | 'tombstoned' {
        const decision = decide(transaction.organizationProjection.findTenant(event.customerId, event.tenantId!), event);

        if (decision === 'stale' || decision === 'tombstoned') {
            return decision;
        }

        transaction.organizationProjection.saveTenant({
            customerId: event.customerId,
            tenantId: event.tenantId!,
            label: event.label,
            status: event.status,
            sourceRevision: event.sourceRevision,
            updatedAtMs: nowMs,
        });

        if (decision !== 'updated') {
            audit.push(this.statusApplied(event, nowMs));
        }

        return decision;
    }

    private statusApplied(event: ValidEvent, nowMs: number): AuditEvent {
        return this.auditEvents.statusApplied({
            entity: event.entity,
            customerId: event.customerId,
            ...(event.tenantId === undefined ? {} : { tenantId: event.tenantId }),
            resultingStatus: event.status,
            sourceRevision: event.sourceRevision,
            occurredAtMs: nowMs,
            correlationId: event.eventId,
        });
    }

    private readNowMs(): number {
        const nowMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
            throw new RangeError('Organization event clock value is invalid.');
        }

        return nowMs;
    }
}

/**
 * What an event does to the stored state. The revision fence comes first, so a replay is `stale` even for a deleted
 * entity; a newer event on a tombstone is refused, since recreation or identifier reuse has no source contract yet.
 */
const decide = (
    stored: Readonly<{ status: OrganizationStatus; sourceRevision: number }> | undefined,
    event: ValidEvent
): 'created' | 'status-changed' | 'updated' | 'stale' | 'tombstoned' => {
    if (stored === undefined) {
        return 'created';
    }

    if (event.sourceRevision <= stored.sourceRevision) {
        return 'stale';
    }

    if (stored.status === 'deleted') {
        return 'tombstoned';
    }

    return stored.status === event.status ? 'updated' : 'status-changed';
};

const parseEvent = (value: unknown, nowMs: number): Parsed => {
    const reject = (target?: Target, eventId?: string): Parsed =>
        Object.freeze({
            status: 'rejected' as const,
            rejection: Object.freeze({
                reasonCode: 'schema-rejected' as const,
                occurredAtMs: nowMs,
                ...(target === undefined ? {} : { target }),
                ...(eventId === undefined ? {} : { correlationId: eventId }),
            }),
        });

    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
        return reject();
    }

    const body = value as Record<string, unknown>;
    const entity = body.entity;
    const eventId = isValidEventId(body.eventId) ? body.eventId : undefined;
    const customerId = CustomerIdSchema.safeParse(body.customerId);

    if ((entity !== 'customer' && entity !== 'tenant') || !customerId.success) {
        return reject(undefined, eventId);
    }

    const tenantId = entity === 'tenant' ? TenantIdSchema.safeParse(body.tenantId) : undefined;

    if (tenantId !== undefined && !tenantId.success) {
        return reject(undefined, eventId);
    }

    // From here the event names its entity, so the rejection can be attributed to it.
    const target: Target =
        entity === 'customer'
            ? { entity, customerId: customerId.data }
            : { entity, customerId: customerId.data, tenantId: tenantId!.data! };
    const expectedKeys = entity === 'customer' ? CUSTOMER_KEYS : TENANT_KEYS;

    if (
        eventId === undefined ||
        Object.keys(body).length !== expectedKeys.length ||
        !expectedKeys.every(key => Object.hasOwn(body, key)) ||
        !Number.isSafeInteger(body.sourceRevision) ||
        (body.sourceRevision as number) < 0 ||
        !STATUSES.has(body.status) ||
        !isValidLabel(body.label)
    ) {
        return reject(target, eventId);
    }

    return Object.freeze({
        status: 'valid' as const,
        event: Object.freeze({
            eventId,
            entity,
            customerId: customerId.data,
            ...(tenantId === undefined ? {} : { tenantId: tenantId.data! }),
            sourceRevision: body.sourceRevision as number,
            status: body.status as OrganizationStatus,
            label: body.label as string,
        }),
    });
};

const CUSTOMER_KEYS = Object.freeze(['eventId', 'entity', 'customerId', 'sourceRevision', 'status', 'label']);
const TENANT_KEYS = Object.freeze([...CUSTOMER_KEYS, 'tenantId']);

const isValidEventId = (value: unknown): value is string =>
    typeof value === 'string' && value.length >= 1 && value.length <= MAX_EVENT_ID_LENGTH && !/[\p{Cc}\s]/u.test(value);

const isValidLabel = (value: unknown): value is string =>
    typeof value === 'string' &&
    value.length >= 1 &&
    value.length <= MAX_LABEL_LENGTH &&
    value.trim() === value &&
    !/\p{Cc}/u.test(value);
