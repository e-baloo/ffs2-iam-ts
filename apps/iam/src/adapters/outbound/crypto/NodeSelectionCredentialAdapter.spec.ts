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
import { NodeSelectionCredentialAdapter } from './NodeSelectionCredentialAdapter';

describe('NodeSelectionCredentialAdapter', () => {
    it('issues independent 256-bit opaque values and returns only their SHA-256 digests', () => {
        const adapter = new NodeSelectionCredentialAdapter();
        const ticket = adapter.issue();
        const browserBinding = adapter.issue();

        expect(ticket.value).toMatch(/^[A-Za-z0-9_-]{43}$/);
        expect(browserBinding.value).toMatch(/^[A-Za-z0-9_-]{43}$/);
        expect(ticket.value).not.toBe(browserBinding.value);
        expect(ticket.digest).toMatch(/^[0-9a-f]{64}$/);
        expect(browserBinding.digest).toMatch(/^[0-9a-f]{64}$/);
        expect(ticket.digest).toBe(adapter.digest(ticket.value));
        expect(browserBinding.digest).toBe(adapter.digest(browserBinding.value));
        expect(ticket.digest).not.toContain(ticket.value);
        expect(browserBinding.digest).not.toContain(browserBinding.value);
    });

    it('rejects values that are not 256-bit base64url credentials', () => {
        const adapter = new NodeSelectionCredentialAdapter();

        expect(() => adapter.digest('short')).toThrow('Selection credential is invalid.');
        expect(() => adapter.digest('a'.repeat(44))).toThrow('Selection credential is invalid.');
    });
});
