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
import { NodeRefreshCredentialAdapter } from './NodeRefreshCredentialAdapter';

describe('NodeRefreshCredentialAdapter', () => {
    it('issues a high-entropy opaque credential and exposes only its SHA-256 digest for persistence', () => {
        const adapter = new NodeRefreshCredentialAdapter();
        const issued = adapter.issue();

        expect(issued.value).toMatch(/^[A-Za-z0-9_-]{43}$/);
        expect(issued.digest).toMatch(/^[0-9a-f]{64}$/);
        expect(issued.digest).not.toContain(issued.value);
        expect(adapter.digest(issued.value)).toBe(issued.digest);
        expect(adapter.issue().value).not.toBe(issued.value);
    });

    it('rejects malformed or oversized refresh credentials without echoing them', () => {
        const adapter = new NodeRefreshCredentialAdapter();

        expect(() => adapter.digest('')).toThrow('Refresh credential is invalid.');
        expect(() => adapter.digest('x'.repeat(1_000_000))).toThrow('Refresh credential is invalid.');
        expect(() => adapter.digest('refresh-token')).toThrow('Refresh credential is invalid.');
    });
});
