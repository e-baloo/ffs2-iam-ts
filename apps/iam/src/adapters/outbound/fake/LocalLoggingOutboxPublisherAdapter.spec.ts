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

import { describe, expect, it } from 'vitest';
import { LocalLoggingOutboxPublisherAdapter } from './LocalLoggingOutboxPublisherAdapter';

describe('local logging outbox publisher fake', () => {
    it('logs the complete current event envelope and reports local-only durability', async () => {
        const lines: string[] = [];
        const publisher = new LocalLoggingOutboxPublisherAdapter(line => lines.push(line));

        await expect(
            publisher.publish({
                eventId: 'event-local-1',
                schemaVersion: 1,
                payloadJson: '{"eventId":"event-local-1","action":"test.created"}',
            })
        ).resolves.toEqual({ durability: 'local-only' });

        expect(lines).toHaveLength(1);
        expect(JSON.parse(lines[0] ?? '')).toEqual({
            adapter: 'local-outbox-fake',
            eventId: 'event-local-1',
            schemaVersion: 1,
            payloadJson: '{"eventId":"event-local-1","action":"test.created"}',
        });
    });

    it('propagates logger failure so the relay will not acknowledge the event', async () => {
        const publisher = new LocalLoggingOutboxPublisherAdapter(() => {
            throw new Error('local log unavailable');
        });

        await expect(
            publisher.publish({ eventId: 'event-local-1', schemaVersion: 1, payloadJson: '{}' })
        ).rejects.toThrow('local log unavailable');
    });
});
