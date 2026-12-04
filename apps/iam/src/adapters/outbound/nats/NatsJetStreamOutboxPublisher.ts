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

import type { JetStreamClient } from '@nats-io/jetstream';
import type { OutboxPublisherPort } from '../../../application/ports/OutboxPublisherPort';

const encoder = new TextEncoder();

/** Publishes fixed outbox payloads and resolves only after JetStream acknowledges storage. */
export class NatsJetStreamOutboxPublisher implements OutboxPublisherPort {
    constructor(
        private readonly jetStream: Pick<JetStreamClient, 'publish'>,
        private readonly subject: string
    ) {
        if (!isPublishSubject(subject)) {
            throw new TypeError('NATS audit subject is invalid.');
        }
    }

    async publish(event: Parameters<OutboxPublisherPort['publish']>[0]): Promise<void> {
        await this.jetStream.publish(this.subject, encoder.encode(event.payloadJson), {
            msgID: event.eventId,
        });
    }
}

const isPublishSubject = (subject: string): boolean =>
    subject.length > 0 &&
    subject.split('.').every(token => /^[A-Za-z0-9_-]+$/.test(token));
