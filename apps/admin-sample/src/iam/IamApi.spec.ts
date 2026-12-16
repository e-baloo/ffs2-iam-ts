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
import { createIamApi, parsePage } from './IamApi';

const PAGE = {
    items: [{ id: '1000000001', label: 'Alpha' }],
    pagination: { page: 1, page_size: 25, total_items: 1, total_pages: 1 },
};
const json = (status: number, body: unknown): Response =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const apiWith = (response: () => Promise<Response>) => {
    const fetchFunction = vi.fn(response);

    return { fetchFunction, api: createIamApi(fetchFunction as unknown as typeof fetch) };
};

describe('createIamApi', () => {
    it('lists a selection page with cookies only and no credential in the URL', async () => {
        const { api, fetchFunction } = apiWith(async () => json(200, PAGE));

        await expect(api.listSelection(2)).resolves.toEqual({ status: 'listed', page: PAGE });
        expect(fetchFunction).toHaveBeenCalledExactlyOnceWith('/auth/customer-selection?page=2', {
            credentials: 'same-origin',
            cache: 'no-store',
            method: 'GET',
        });
    });

    it('maps list failures to unavailable (no context) or error (anything else, including a malformed page)', async () => {
        await expect(apiWith(async () => json(401, {})).api.listSelection(1)).resolves.toEqual({ status: 'unavailable' });
        await expect(apiWith(async () => json(503, {})).api.listSelection(1)).resolves.toEqual({ status: 'error' });
        await expect(apiWith(async () => json(200, { items: [{ id: 1 }] })).api.listSelection(1)).resolves.toEqual({ status: 'error' });
        await expect(apiWith(async () => Promise.reject(new TypeError('network'))).api.listSelection(1)).resolves.toEqual({ status: 'error' });
    });

    it('confirms with an empty or customer body and parses each documented outcome', async () => {
        const confirmed = apiWith(async () => json(200, { accessToken: 'jwt', accessTokenExpiresAtMs: 9 }));

        await expect(confirmed.api.confirmSelection('1000000001')).resolves.toEqual({
            status: 'confirmed',
            token: { accessToken: 'jwt', expiresAtMs: 9 },
        });
        expect(confirmed.fetchFunction).toHaveBeenCalledWith(
            '/auth/customer-selection/confirm',
            expect.objectContaining({ method: 'POST', body: '{"customerId":"1000000001"}', headers: { 'content-type': 'application/json' } })
        );

        const automatic = apiWith(async () => json(200, { status: 'selection-required', options: PAGE }));
        await expect(automatic.api.confirmSelection()).resolves.toEqual({ status: 'selection-required', page: PAGE });
        expect(automatic.fetchFunction).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ body: '{}' }));

        await expect(apiWith(async () => json(401, {})).api.confirmSelection()).resolves.toEqual({ status: 'unavailable' });
        await expect(apiWith(async () => json(403, {})).api.confirmSelection()).resolves.toEqual({ status: 'denied' });
        await expect(apiWith(async () => json(200, { unexpected: true })).api.confirmSelection()).resolves.toEqual({ status: 'error' });
        await expect(apiWith(async () => json(503, {})).api.confirmSelection()).resolves.toEqual({ status: 'error' });
    });

    it('cancels and treats an already-gone context as cancelled', async () => {
        await expect(apiWith(async () => new Response(null, { status: 204 })).api.cancelSelection()).resolves.toBe(true);
        await expect(apiWith(async () => json(401, {})).api.cancelSelection()).resolves.toBe(true);
        await expect(apiWith(async () => json(503, {})).api.cancelSelection()).resolves.toBe(false);
    });

    it('sends the access token only as a Bearer header for switch and logout', async () => {
        const switched = apiWith(async () => json(200, { accessToken: 'jwt2', accessTokenExpiresAtMs: 10 }));

        await expect(switched.api.switchCustomer('jwt1', '1000000002')).resolves.toEqual({
            status: 'switched',
            token: { accessToken: 'jwt2', expiresAtMs: 10 },
        });
        expect(switched.fetchFunction).toHaveBeenCalledExactlyOnceWith('/auth/switch-customer', {
            credentials: 'same-origin',
            cache: 'no-store',
            method: 'POST',
            headers: { 'content-type': 'application/json', authorization: 'Bearer jwt1' },
            body: '{"customerId":"1000000002"}',
        });

        await expect(apiWith(async () => json(200, { status: 'unchanged' })).api.switchCustomer('t', '1')).resolves.toEqual({ status: 'unchanged' });
        await expect(apiWith(async () => json(401, {})).api.switchCustomer('t', '1')).resolves.toEqual({ status: 'unauthenticated' });
        await expect(apiWith(async () => json(403, {})).api.switchCustomer('t', '1')).resolves.toEqual({ status: 'denied' });
        await expect(apiWith(async () => json(400, {})).api.switchCustomer('t', '1')).resolves.toEqual({ status: 'error' });

        const loggedOut = apiWith(async () => new Response(null, { status: 204 }));
        await expect(loggedOut.api.logout('jwt1')).resolves.toEqual({ status: 'logged-out' });
        expect(loggedOut.fetchFunction).toHaveBeenCalledWith(
            '/auth/logout',
            expect.objectContaining({ headers: { 'content-type': 'application/json', authorization: 'Bearer jwt1' }, body: '{}' })
        );
        await expect(apiWith(async () => json(401, {})).api.logout('t')).resolves.toEqual({ status: 'unauthenticated' });
        await expect(apiWith(async () => json(503, {})).api.logout('t')).resolves.toEqual({ status: 'error' });
    });
});

describe('parsePage', () => {
    it('accepts the documented envelope and rejects anything partial or malformed', () => {
        expect(parsePage(PAGE)).toEqual(PAGE);
        expect(parsePage({ ...PAGE, items: [] })).toBeDefined();

        for (const value of [
            undefined,
            null,
            [],
            { ...PAGE, items: 'x' },
            { ...PAGE, items: [{ id: '', label: 'x' }] },
            { ...PAGE, items: [{ id: '1', label: 2 }] },
            { ...PAGE, pagination: { ...PAGE.pagination, page: -1 } },
            { ...PAGE, pagination: { ...PAGE.pagination, total_pages: 1.5 } },
            { items: PAGE.items },
        ]) {
            expect(parsePage(value)).toBeUndefined();
        }
    });
});
