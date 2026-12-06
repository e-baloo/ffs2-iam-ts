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

import type { IncomingHttpHeaders } from 'node:http';
import { describe, expect, it, vi } from 'vitest';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { parseUuidV7 } from '../../../types/UuidV7';
import { COORDINATION_ID_HEADER_NAME, HttpCoordinationIdAdapter } from './HttpCoordinationIdAdapter';

const suppliedId = parseUuidV7('018F47A2-7B3C-7DEF-8ABC-1234567890AB');
const generatedId = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890cd');

describe('HttpCoordinationIdAdapter', () => {
    it('preserves a supplied UUIDv7 without invoking the generator', () => {
        const uuidV7: UuidV7Port = { generate: vi.fn(() => generatedId) };
        const adapter = new HttpCoordinationIdAdapter(uuidV7);

        expect(adapter.resolve({ [COORDINATION_ID_HEADER_NAME]: suppliedId } as IncomingHttpHeaders)).toBe(suppliedId);
        expect(uuidV7.generate).not.toHaveBeenCalled();
    });

    it('generates a UUIDv7 only when the optional header is absent', () => {
        const uuidV7: UuidV7Port = { generate: vi.fn(() => generatedId) };
        const adapter = new HttpCoordinationIdAdapter(uuidV7);

        expect(adapter.resolve({})).toBe(generatedId);
        expect(uuidV7.generate).toHaveBeenCalledOnce();
    });

    it.each([
        ['malformed value', 'not-a-uuid'],
        ['multiple header values', [suppliedId, generatedId]],
        ['empty value', ''],
    ])('rejects %s without generating a replacement', (_description, value) => {
        const uuidV7: UuidV7Port = { generate: vi.fn(() => generatedId) };
        const adapter = new HttpCoordinationIdAdapter(uuidV7);

        expect(() => adapter.resolve({ [COORDINATION_ID_HEADER_NAME]: value } as IncomingHttpHeaders)).toThrow(
            'HTTP coordination ID header is invalid.'
        );
        expect(uuidV7.generate).not.toHaveBeenCalled();
    });
});
