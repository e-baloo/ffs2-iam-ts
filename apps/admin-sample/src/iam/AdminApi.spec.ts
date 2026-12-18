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
import { createAdminApi, createAdminClient, parsePage, type ApiResult } from './AdminApi';

const PAGE_INFO = { page: 1, pageSize: 25, totalItems: 1, totalPages: 1 };
const USER_ID = '018f47a2-7b3c-7def-8abc-00000000c001';
const ROLE_ID = '018f47a2-7b3c-7def-8abc-00000000d001';
const MEMBER = { userId: USER_ID, label: 'Alice', status: 'active', createdAtMs: 5 };
const json = (status: number, body: unknown): Response =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const apiWith = (response: () => Promise<Response>) => {
    const fetchFunction = vi.fn((_url: string, _init?: RequestInit) => response());

    return { fetchFunction, api: createAdminApi(fetchFunction as unknown as typeof fetch) };
};

describe('createAdminApi', () => {
    it('reads a member page with the Bearer token only in the header, and the search as a query value', async () => {
        const { api, fetchFunction } = apiWith(async () => json(200, { items: [MEMBER], pagination: PAGE_INFO }));

        await expect(api.listMembers('jwt', { page: 2, search: 'ali ce&x=1' })).resolves.toEqual({
            status: 'ok',
            value: { items: [MEMBER], pagination: PAGE_INFO },
        });
        expect(fetchFunction).toHaveBeenCalledExactlyOnceWith('/admin/memberships?page=2&q=ali+ce%26x%3D1', {
            credentials: 'same-origin',
            cache: 'no-store',
            method: 'GET',
            headers: { authorization: 'Bearer jwt' },
        });
        expect(String(fetchFunction.mock.calls[0]?.[0])).not.toContain('jwt');
    });

    it('omits an empty search and refuses a page with one malformed item as a whole', async () => {
        const first = apiWith(async () => json(200, { items: [], pagination: { ...PAGE_INFO, totalItems: 0, totalPages: 0 } }));

        await first.api.listMembers('jwt', { page: 1, search: '' });
        expect(first.fetchFunction.mock.calls[0]?.[0]).toBe('/admin/memberships?page=1');

        for (const item of [{ ...MEMBER, status: 'deleted' }, { ...MEMBER, label: 3 }, { ...MEMBER, createdAtMs: -1 }, { userId: '' }]) {
            await expect(
                apiWith(async () => json(200, { items: [MEMBER, item], pagination: PAGE_INFO })).api.listMembers('jwt', { page: 1 })
            ).resolves.toEqual({ status: 'error' });
        }
    });

    it('maps every documented failure to a status and keeps IAM’s reason on 403 and 409 only', async () => {
        const cases: readonly [number, unknown, ApiResult<unknown>][] = [
            [401, { error: 'unauthenticated' }, { status: 'unauthenticated' }],
            [403, { error: 'recent-proof-required' }, { status: 'forbidden', reason: 'recent-proof-required' }],
            [403, {}, { status: 'forbidden' }],
            [403, { error: 'x'.repeat(65) }, { status: 'forbidden' }],
            [404, { error: 'not-found' }, { status: 'not-found' }],
            [409, { error: 'last-administrator' }, { status: 'conflict', reason: 'last-administrator' }],
            [400, {}, { status: 'error' }],
            [503, {}, { status: 'error' }],
        ];

        for (const [status, body, expected] of cases) {
            await expect(apiWith(async () => json(status, body)).api.setMemberStatus('jwt', USER_ID, 'suspended'), String(status)).resolves.toEqual(expected);
        }

        await expect(apiWith(async () => Promise.reject(new TypeError('network'))).api.listRoles('jwt', 1)).resolves.toEqual({ status: 'error' });
    });

    it('writes a status and a label as the exact JSON bodies and expects 204', async () => {
        const status = apiWith(async () => new Response(null, { status: 204 }));
        const label = apiWith(async () => new Response(null, { status: 204 }));

        await expect(status.api.setMemberStatus('jwt', USER_ID, 'suspended')).resolves.toEqual({ status: 'ok', value: undefined });
        await expect(label.api.setMemberLabel('jwt', USER_ID, null)).resolves.toEqual({ status: 'ok', value: undefined });
        expect(status.fetchFunction).toHaveBeenCalledWith(`/admin/memberships/${USER_ID}/status`, expect.objectContaining({
            method: 'PUT',
            body: '{"status":"suspended"}',
            headers: { 'content-type': 'application/json', authorization: 'Bearer jwt' },
        }));
        expect(label.fetchFunction).toHaveBeenCalledWith(`/admin/memberships/${USER_ID}/label`, expect.objectContaining({ body: '{"label":null}' }));
        await expect(apiWith(async () => json(200, {})).api.setMemberLabel('jwt', USER_ID, 'x')).resolves.toEqual({ status: 'error' });
    });

    it('reads a role, its rules and its holders, and never builds a URL from an unsafe id', async () => {
        const detail = {
            id: ROLE_ID,
            name: 'Admin',
            scope: { kind: 'tenant', tenantId: 'paris' },
            allowCount: 2,
            denyCount: 1,
            createdAtMs: 1,
            updatedAtMs: 2,
        };
        const role = apiWith(async () => json(200, detail));

        await expect(role.api.getRole('jwt', ROLE_ID)).resolves.toEqual({ status: 'ok', value: detail });
        expect(role.fetchFunction.mock.calls[0]?.[0]).toBe(`/admin/roles/${ROLE_ID}`);

        const rules = apiWith(async () => json(200, { items: [{ permissionId: 'bc:read', effect: 'deny' }], pagination: PAGE_INFO }));

        await expect(rules.api.listRoleRules('jwt', ROLE_ID, 3)).resolves.toMatchObject({ status: 'ok' });
        expect(rules.fetchFunction.mock.calls[0]?.[0]).toBe(`/admin/roles/${ROLE_ID}/permissions?page=3`);

        const holders = apiWith(async () =>
            json(200, { items: [{ principalKind: 'machine-principal', principalId: 'p1', label: null, createdAtMs: 1 }], pagination: PAGE_INFO })
        );

        await expect(holders.api.listRoleHolders('jwt', ROLE_ID, 1)).resolves.toMatchObject({ status: 'ok' });
        expect(holders.fetchFunction.mock.calls[0]?.[0]).toBe(`/admin/roles/${ROLE_ID}/assignments?page=1`);

        const unreachable = apiWith(async () => json(200, {}));

        for (const unsafe of ['../operator', 'a/b', '', 'x?y=1', 'a'.repeat(65)]) {
            await expect(unreachable.api.getRole('jwt', unsafe), unsafe).resolves.toEqual({ status: 'not-found' });
            await expect(unreachable.api.setMemberStatus('jwt', unsafe, 'active'), unsafe).resolves.toEqual({ status: 'not-found' });
        }

        expect(unreachable.fetchFunction).not.toHaveBeenCalled();
        await expect(apiWith(async () => json(200, { ...detail, scope: { kind: 'tenant' } })).api.getRole('jwt', ROLE_ID)).resolves.toEqual({ status: 'error' });
    });

    it('parses only complete pages', () => {
        const item = (value: unknown) => (typeof value === 'number' ? value : undefined);

        expect(parsePage({ items: [1, 2], pagination: PAGE_INFO }, item)).toEqual({ items: [1, 2], pagination: PAGE_INFO });
        expect(parsePage({ items: [1, 'x'], pagination: PAGE_INFO }, item)).toBeUndefined();
        expect(parsePage({ items: [], pagination: { ...PAGE_INFO, totalPages: -1 } }, item)).toBeUndefined();
        expect(parsePage({ items: [] }, item)).toBeUndefined();
        expect(parsePage(null, item)).toBeUndefined();
    });
});

describe('createAdminClient', () => {
    it('supplies the session token to each call and answers unauthenticated when no session is left', async () => {
        const listRoles = vi.fn(async (): Promise<ApiResult<never>> => ({ status: 'error' }));
        const api = { listRoles } as unknown as Parameters<typeof createAdminClient>[0];
        const request = vi.fn(async (call: (token: string) => Promise<{ status: string }>) => call('session-token'));
        const client = createAdminClient(api, request as never);

        await expect(client.listRoles(2)).resolves.toEqual({ status: 'error' });
        expect(listRoles).toHaveBeenCalledExactlyOnceWith('session-token', 2);

        const ended = createAdminClient(api, (async () => undefined) as never);

        await expect(ended.listRoles(1)).resolves.toEqual({ status: 'unauthenticated' });
    });
});
