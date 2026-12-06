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

import { describe, expect, it, vi } from 'vitest';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { parseUuidV7 } from '../../../types/UuidV7';
import { COORDINATION_ID_TRANSPORT_KEY } from '../coordination/coordinationIdTransportKey';
import { GrpcCoordinationIdMetadataAdapter, type GrpcMetadataPort } from './GrpcCoordinationIdMetadataAdapter';

const suppliedId = parseUuidV7('018F47A2-7B3C-7DEF-8ABC-1234567890AB');
const generatedId = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890cd');

class TestMetadata implements GrpcMetadataPort {
    private readonly values = new Map<string, unknown[]>();

    get(key: string): readonly unknown[] {
        return this.values.get(key) ?? [];
    }

    set(key: string, value: string): this {
        this.values.set(key, [value]);

        return this;
    }

    seed(key: string, ...values: unknown[]): void {
        this.values.set(key, values);
    }
}

describe('GrpcCoordinationIdMetadataAdapter', () => {
    it('preserves one inbound metadata value unchanged', () => {
        const uuidV7: UuidV7Port = { generate: vi.fn(() => generatedId) };
        const adapter = new GrpcCoordinationIdMetadataAdapter(uuidV7);
        const metadata = new TestMetadata();
        metadata.seed(COORDINATION_ID_TRANSPORT_KEY, suppliedId);

        expect(adapter.resolveIncoming(metadata)).toBe(suppliedId);
        expect(metadata.get(COORDINATION_ID_TRANSPORT_KEY)).toEqual([suppliedId]);
        expect(uuidV7.generate).not.toHaveBeenCalled();
    });

    it('generates and attaches an inbound ID when metadata is absent', () => {
        const uuidV7: UuidV7Port = { generate: vi.fn(() => generatedId) };
        const adapter = new GrpcCoordinationIdMetadataAdapter(uuidV7);
        const metadata = new TestMetadata();

        expect(adapter.resolveIncoming(metadata)).toBe(generatedId);
        expect(metadata.get(COORDINATION_ID_TRANSPORT_KEY)).toEqual([generatedId]);
        expect(uuidV7.generate).toHaveBeenCalledOnce();
    });

    it('propagates the current operation ID and rejects conflicting metadata', () => {
        const uuidV7: UuidV7Port = { generate: vi.fn(() => generatedId) };
        const adapter = new GrpcCoordinationIdMetadataAdapter(uuidV7);
        const metadata = new TestMetadata();

        expect(adapter.propagateOutgoing(metadata, suppliedId)).toBe(suppliedId);
        expect(metadata.get(COORDINATION_ID_TRANSPORT_KEY)).toEqual([suppliedId]);

        metadata.seed(COORDINATION_ID_TRANSPORT_KEY, generatedId);
        expect(() => adapter.propagateOutgoing(metadata, suppliedId)).toThrow(
            'gRPC coordination ID metadata conflicts with the current operation.'
        );
        expect(metadata.get(COORDINATION_ID_TRANSPORT_KEY)).toEqual([generatedId]);
    });

    it('generates and attaches an outbound ID when there is no current or existing value', () => {
        const uuidV7: UuidV7Port = { generate: vi.fn(() => generatedId) };
        const adapter = new GrpcCoordinationIdMetadataAdapter(uuidV7);
        const metadata = new TestMetadata();

        expect(adapter.propagateOutgoing(metadata)).toBe(generatedId);
        expect(metadata.get(COORDINATION_ID_TRANSPORT_KEY)).toEqual([generatedId]);
        expect(uuidV7.generate).toHaveBeenCalledOnce();
    });

    it.each([
        ['malformed UUIDv7', ['not-a-uuid']],
        ['multiple values', [suppliedId, generatedId]],
        ['binary value', [Buffer.from(suppliedId)]],
    ])('rejects %s instead of silently generating a replacement', (_description, values) => {
        const uuidV7: UuidV7Port = { generate: vi.fn(() => generatedId) };
        const adapter = new GrpcCoordinationIdMetadataAdapter(uuidV7);
        const metadata = new TestMetadata();
        metadata.seed(COORDINATION_ID_TRANSPORT_KEY, ...values);

        expect(() => adapter.resolveIncoming(metadata)).toThrow('gRPC coordination ID metadata is invalid.');
        expect(uuidV7.generate).not.toHaveBeenCalled();
    });
});
