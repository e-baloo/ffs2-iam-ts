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

import type { LeasedOutboxEvent } from './OutboxDeliveryPort';

export interface OutboxPublishReceipt {
    readonly durability: 'durable' | 'local-only';
}

/** Publishes to a configured destination and declares whether acknowledgement is durable. */
export interface OutboxPublisherPort {
    publish(
        event: Pick<LeasedOutboxEvent, 'eventId' | 'schemaVersion' | 'payloadJson'>
    ): Promise<OutboxPublishReceipt>;
}
