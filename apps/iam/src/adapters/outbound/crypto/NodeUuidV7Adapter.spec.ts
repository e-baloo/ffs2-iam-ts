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
import { UuidV7Schema } from '../../../types/UuidV7';
import { NodeUuidV7Adapter } from './NodeUuidV7Adapter';

describe('NodeUuidV7Adapter', () => {
    it('generates UUIDv7 identifiers accepted by the shared contract', () => {
        const adapter = new NodeUuidV7Adapter();
        const first = adapter.generate();
        const second = adapter.generate();

        expect(UuidV7Schema.safeParse(first).success).toBe(true);
        expect(UuidV7Schema.safeParse(second).success).toBe(true);
        expect(first).not.toBe(second);
    });
});
