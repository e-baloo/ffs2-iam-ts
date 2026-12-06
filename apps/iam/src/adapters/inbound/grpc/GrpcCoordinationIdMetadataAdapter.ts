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

import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { resolveCoordinationId } from '../../../application/correlation/resolveCoordinationId';
import { parseUuidV7, type UuidV7 } from '../../../types/UuidV7';
import { COORDINATION_ID_TRANSPORT_KEY } from '../coordination/coordinationIdTransportKey';

/** Structural subset implemented by gRPC Metadata without coupling IAM to a client package. */
export interface GrpcMetadataPort {
    get(key: string): readonly unknown[];
    set(key: string, value: string): unknown;
}

/** Correlation-only adapter; it does not authenticate the gRPC peer or authorize an RPC. */
export class GrpcCoordinationIdMetadataAdapter {
    constructor(private readonly uuidV7: UuidV7Port) {}

    /** Inbound boundary: preserve one existing value or generate and attach an ID when absent. */
    resolveIncoming(metadata: GrpcMetadataPort): UuidV7 {
        const existing = readSingleValue(metadata);
        const coordinationId =
            existing === undefined ? resolveCoordinationId(undefined, this.uuidV7) : parseMetadataUuidV7(existing);

        if (existing === undefined) {
            metadata.set(COORDINATION_ID_TRANSPORT_KEY, coordinationId);
        }

        return coordinationId;
    }

    /** Outbound boundary: carry the current operation ID, preserving matching metadata unchanged. */
    propagateOutgoing(metadata: GrpcMetadataPort, currentCoordinationId?: UuidV7): UuidV7 {
        const existing = readSingleValue(metadata);
        const existingId = existing === undefined ? undefined : parseMetadataUuidV7(existing);
        const current = currentCoordinationId === undefined ? undefined : parseUuidV7(currentCoordinationId);

        if (existingId !== undefined && current !== undefined && existingId !== current) {
            throw new TypeError('gRPC coordination ID metadata conflicts with the current operation.');
        }

        const coordinationId = existingId ?? current ?? resolveCoordinationId(undefined, this.uuidV7);

        if (existingId === undefined) {
            metadata.set(COORDINATION_ID_TRANSPORT_KEY, coordinationId);
        }

        return coordinationId;
    }
}

const readSingleValue = (metadata: GrpcMetadataPort): string | undefined => {
    const values = metadata.get(COORDINATION_ID_TRANSPORT_KEY);

    if (values.length === 0) {
        return undefined;
    }

    if (values.length !== 1 || typeof values[0] !== 'string') {
        throw new TypeError('gRPC coordination ID metadata is invalid.');
    }

    return values[0];
};

const parseMetadataUuidV7 = (value: string): UuidV7 => {
    try {
        return parseUuidV7(value);
    } catch {
        throw new TypeError('gRPC coordination ID metadata is invalid.');
    }
};
