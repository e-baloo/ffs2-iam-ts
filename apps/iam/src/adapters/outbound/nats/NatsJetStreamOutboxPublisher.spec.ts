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
import { describe, expect, it } from 'vitest';
import { NatsJetStreamOutboxPublisher } from './NatsJetStreamOutboxPublisher';

describe('NATS JetStream outbox publisher', () => {
    it('publishes the stable event ID as the JetStream deduplication message ID and awaits its acknowledgement', async () => {
        const published: Array<{ subject: string; payload: Uint8Array; messageId: string | undefined }> = [];
        const jetStream = {
            publish: async (subject: string, payload: Uint8Array, options?: { readonly msgID?: string }) => {
                published.push({ subject, payload, messageId: options?.msgID });
                return { stream: 'IAM_AUDIT', seq: 1, duplicate: false };
            },
        } as unknown as Pick<JetStreamClient, 'publish'>;
        const publisher = new NatsJetStreamOutboxPublisher(jetStream, 'iam.audit.v1');

        await expect(
            publisher.publish({
                eventId: 'event-1',
                schemaVersion: 1,
                payloadJson: '{"eventId":"event-1"}',
            })
        ).resolves.toBeUndefined();

        expect(published).toHaveLength(1);
        expect(published[0]?.subject).toBe('iam.audit.v1');
        expect(published[0]?.messageId).toBe('event-1');
        expect(new TextDecoder().decode(published[0]?.payload)).toBe('{"eventId":"event-1"}');
    });

    it('propagates a missing durable publish acknowledgement as a failure', async () => {
        const publisher = new NatsJetStreamOutboxPublisher(
            {
                publish: async () => {
                    throw new Error('no JetStream acknowledgement');
                },
            } as unknown as Pick<JetStreamClient, 'publish'>,
            'iam.audit.v1'
        );

        await expect(
            publisher.publish({ eventId: 'event-1', schemaVersion: 1, payloadJson: '{}' })
        ).rejects.toThrow('no JetStream acknowledgement');
    });

    it('rejects invalid or wildcard publication subjects', () => {
        const jetStream = { publish: async () => ({}) } as unknown as Pick<JetStreamClient, 'publish'>;

        expect(() => new NatsJetStreamOutboxPublisher(jetStream, '')).toThrow('NATS audit subject is invalid.');
        expect(() => new NatsJetStreamOutboxPublisher(jetStream, 'iam.>')).toThrow('NATS audit subject is invalid.');
        expect(() => new NatsJetStreamOutboxPublisher(jetStream, 'iam..audit')).toThrow('NATS audit subject is invalid.');
    });
});
