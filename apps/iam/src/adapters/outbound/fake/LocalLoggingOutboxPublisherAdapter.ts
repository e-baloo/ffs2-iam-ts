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

import type { OutboxPublisherPort, OutboxPublishReceipt } from '../../../application/ports/OutboxPublisherPort';

export type LocalOutboxEventLogger = (serializedEvent: string) => void;

/**
 * Development-only stand-in for an event destination. It logs the current
 * payload verbatim and explicitly does not claim durable delivery.
 * Do not use for production or real identities before the audit format and
 * redaction/ACL contracts are approved.
 */
export class LocalLoggingOutboxPublisherAdapter implements OutboxPublisherPort {
    constructor(private readonly log: LocalOutboxEventLogger = serializedEvent => console.info(serializedEvent)) {}

    async publish(event: Parameters<OutboxPublisherPort['publish']>[0]): Promise<OutboxPublishReceipt> {
        this.log(
            JSON.stringify({
                adapter: 'local-outbox-fake',
                eventId: event.eventId,
                schemaVersion: event.schemaVersion,
                payloadJson: event.payloadJson,
            })
        );

        return Object.freeze({ durability: 'local-only' });
    }
}
