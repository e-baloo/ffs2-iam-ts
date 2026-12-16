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

import type { AccessTokenState } from '@ffs2/iam-browser-client';

export type SelectionOption = Readonly<{ id: string; label: string }>;

export type SelectionPage = Readonly<{
    items: readonly SelectionOption[];
    pagination: Readonly<{ page: number; page_size: number; total_items: number; total_pages: number }>;
}>;

export type SelectionListResult =
    | Readonly<{ status: 'listed'; page: SelectionPage }>
    /** No usable selection cookies: the pending context is gone or expired. */
    | Readonly<{ status: 'unavailable' }>
    | Readonly<{ status: 'error' }>;

export type ConfirmResult =
    | Readonly<{ status: 'confirmed'; token: AccessTokenState }>
    | Readonly<{ status: 'selection-required'; page: SelectionPage }>
    | Readonly<{ status: 'unavailable' }>
    | Readonly<{ status: 'denied' }>
    | Readonly<{ status: 'error' }>;

export type SwitchResult =
    | Readonly<{ status: 'switched'; token: AccessTokenState }>
    | Readonly<{ status: 'unchanged' }>
    | Readonly<{ status: 'unauthenticated' }>
    | Readonly<{ status: 'denied' }>
    | Readonly<{ status: 'error' }>;

export type LogoutResult = Readonly<{ status: 'logged-out' | 'unauthenticated' | 'error' }>;

/** The browser-facing IAM HTTP contract (docs/05) as typed calls; every failure is a status, never a throw. */
export type IamApi = Readonly<{
    listSelection(page: number): Promise<SelectionListResult>;
    confirmSelection(customerId?: string): Promise<ConfirmResult>;
    cancelSelection(): Promise<boolean>;
    switchCustomer(accessToken: string, customerId: string): Promise<SwitchResult>;
    logout(accessToken: string): Promise<LogoutResult>;
}>;

const JSON_HEADERS = { 'content-type': 'application/json' } as const;

/**
 * Same-origin calls only: cookies travel because the origin matches, and the browser adds the `Origin` header
 * that IAM requires on every mutation. The access token is sent only as a Bearer header, never in a URL.
 */
export const createIamApi = (fetchFunction: typeof fetch): IamApi => {
    const send = async (url: string, init: RequestInit): Promise<Response | undefined> => {
        try {
            return await fetchFunction(url, { credentials: 'same-origin', cache: 'no-store', ...init });
        } catch {
            return undefined;
        }
    };

    return Object.freeze({
        async listSelection(page) {
            const response = await send(`/auth/customer-selection?page=${encodeURIComponent(String(page))}`, {
                method: 'GET',
            });

            if (response === undefined) {
                return { status: 'error' };
            }

            if (response.status === 401) {
                return { status: 'unavailable' };
            }

            const parsed = response.status === 200 ? parsePage(await readJson(response)) : undefined;

            return parsed === undefined ? { status: 'error' } : { status: 'listed', page: parsed };
        },

        async confirmSelection(customerId) {
            const response = await send('/auth/customer-selection/confirm', {
                method: 'POST',
                headers: JSON_HEADERS,
                body: JSON.stringify(customerId === undefined ? {} : { customerId }),
            });

            if (response === undefined) {
                return { status: 'error' };
            }

            if (response.status === 401) {
                return { status: 'unavailable' };
            }

            if (response.status === 403) {
                return { status: 'denied' };
            }

            const body = response.status === 200 ? await readJson(response) : undefined;
            const token = parseToken(body);

            if (token !== undefined) {
                return { status: 'confirmed', token };
            }

            const page =
                isRecord(body) && body.status === 'selection-required' ? parsePage(body.options) : undefined;

            return page === undefined ? { status: 'error' } : { status: 'selection-required', page };
        },

        async cancelSelection() {
            const response = await send('/auth/customer-selection/cancel', {
                method: 'POST',
                headers: JSON_HEADERS,
                body: '{}',
            });

            // 401 means there was nothing left to cancel; either way the browser holds no pending context.
            return response?.status === 204 || response?.status === 401;
        },

        async switchCustomer(accessToken, customerId) {
            const response = await send('/auth/switch-customer', {
                method: 'POST',
                headers: { ...JSON_HEADERS, authorization: `Bearer ${accessToken}` },
                body: JSON.stringify({ customerId }),
            });

            if (response === undefined) {
                return { status: 'error' };
            }

            if (response.status === 401) {
                return { status: 'unauthenticated' };
            }

            if (response.status === 403) {
                return { status: 'denied' };
            }

            const body = response.status === 200 ? await readJson(response) : undefined;
            const token = parseToken(body);

            if (token !== undefined) {
                return { status: 'switched', token };
            }

            return isRecord(body) && body.status === 'unchanged' ? { status: 'unchanged' } : { status: 'error' };
        },

        async logout(accessToken) {
            const response = await send('/auth/logout', {
                method: 'POST',
                headers: { ...JSON_HEADERS, authorization: `Bearer ${accessToken}` },
                body: '{}',
            });

            if (response === undefined) {
                return { status: 'error' };
            }

            return { status: response.status === 204 ? 'logged-out' : response.status === 401 ? 'unauthenticated' : 'error' };
        },
    });
};

const readJson = async (response: Response): Promise<unknown> => {
    try {
        return await response.json();
    } catch {
        return undefined;
    }
};

const isRecord = (value: unknown): value is Record<string, unknown> =>
    value !== null && typeof value === 'object' && !Array.isArray(value);

const parseToken = (body: unknown): AccessTokenState | undefined =>
    isRecord(body) &&
    typeof body.accessToken === 'string' &&
    body.accessToken.length > 0 &&
    Number.isSafeInteger(body.accessTokenExpiresAtMs)
        ? { accessToken: body.accessToken, expiresAtMs: body.accessTokenExpiresAtMs as number }
        : undefined;

const isCount = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;

/** Strict: a malformed page is an error, never a partial list. */
export const parsePage = (value: unknown): SelectionPage | undefined => {
    if (!isRecord(value) || !Array.isArray(value.items) || !isRecord(value.pagination)) {
        return undefined;
    }

    const items: SelectionOption[] = [];

    for (const item of value.items as unknown[]) {
        if (!isRecord(item) || typeof item.id !== 'string' || typeof item.label !== 'string' || item.id.length === 0) {
            return undefined;
        }

        items.push(Object.freeze({ id: item.id, label: item.label }));
    }

    const { page, page_size, total_items, total_pages } = value.pagination;

    return isCount(page) && isCount(page_size) && isCount(total_items) && isCount(total_pages)
        ? Object.freeze({
              items: Object.freeze(items),
              pagination: Object.freeze({ page, page_size, total_items, total_pages }),
          })
        : undefined;
};
