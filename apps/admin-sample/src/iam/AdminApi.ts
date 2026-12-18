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

/** Counts and cursors of one numbered page, as IAM returns them (camelCase, ADR-085). */
export type PageInfo = Readonly<{ page: number; pageSize: number; totalItems: number; totalPages: number }>;
export type Page<T> = Readonly<{ items: readonly T[]; pagination: PageInfo }>;

export type Member = Readonly<{ userId: string; label: string | null; status: 'active' | 'suspended'; createdAtMs: number }>;
export type RoleSummary = Readonly<{ id: string; name: string; allowCount: number; denyCount: number }>;
export type RoleDetail = Readonly<{
    id: string;
    name: string;
    scope: Readonly<{ kind: 'customer' }> | Readonly<{ kind: 'tenant'; tenantId: string }>;
    allowCount: number;
    denyCount: number;
    createdAtMs: number;
    updatedAtMs: number;
}>;
export type RoleRule = Readonly<{ permissionId: string; effect: 'allow' | 'deny' }>;
export type RoleHolder = Readonly<{
    principalKind: 'user' | 'machine-principal';
    principalId: string;
    label: string | null;
    createdAtMs: number;
}>;

/**
 * Every call answers with a status, never throws. `unauthenticated` means the access token was refused (the caller
 * may replace it once); `forbidden` carries IAM's reason when it gave one (`recent-proof-required` means a fresh
 * passkey proof is needed); `not-found` is IAM's single answer for a missing, foreign or malformed target.
 */
export type ApiResult<T> =
    | Readonly<{ status: 'ok'; value: T }>
    | Readonly<{ status: 'unauthenticated' }>
    | Readonly<{ status: 'forbidden'; reason?: string }>
    | Readonly<{ status: 'not-found' }>
    | Readonly<{ status: 'conflict'; reason?: string }>
    | Readonly<{ status: 'error' }>;

export type MemberListQuery = Readonly<{ page: number; search?: string }>;

/** The customer-administrator routes under `/admin`; the customer always comes from the access token. */
export type AdminApi = Readonly<{
    listMembers(accessToken: string, query: MemberListQuery): Promise<ApiResult<Page<Member>>>;
    setMemberStatus(accessToken: string, userId: string, status: 'active' | 'suspended'): Promise<ApiResult<undefined>>;
    setMemberLabel(accessToken: string, userId: string, label: string | null): Promise<ApiResult<undefined>>;
    listRoles(accessToken: string, page: number): Promise<ApiResult<Page<RoleSummary>>>;
    getRole(accessToken: string, roleId: string): Promise<ApiResult<RoleDetail>>;
    listRoleRules(accessToken: string, roleId: string, page: number): Promise<ApiResult<Page<RoleRule>>>;
    listRoleHolders(accessToken: string, roleId: string, page: number): Promise<ApiResult<Page<RoleHolder>>>;
}>;

/** The same calls with the access token supplied by the session, so views never see a credential. */
export type AdminClient = Readonly<{
    [Name in keyof AdminApi]: AdminApi[Name] extends (accessToken: string, ...rest: infer Rest) => infer Result
        ? (...rest: Rest) => Result
        : never;
}>;

const JSON_HEADERS = { 'content-type': 'application/json' } as const;
const SEGMENT = /^[0-9A-Za-z-]{1,64}$/;

export const createAdminApi = (fetchFunction: typeof fetch): AdminApi => {
    const send = async (
        accessToken: string,
        url: string,
        init: Readonly<{ method: 'GET' | 'PUT'; body?: unknown }>
    ): Promise<Response | undefined> => {
        try {
            return await fetchFunction(url, {
                credentials: 'same-origin',
                cache: 'no-store',
                method: init.method,
                headers: init.body === undefined ? { authorization: `Bearer ${accessToken}` } : { ...JSON_HEADERS, authorization: `Bearer ${accessToken}` },
                ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
            });
        } catch {
            return undefined;
        }
    };

    const read = async <T>(
        accessToken: string,
        url: string,
        parse: (body: unknown) => T | undefined
    ): Promise<ApiResult<T>> => {
        const response = await send(accessToken, url, { method: 'GET' });

        if (response === undefined) {
            return { status: 'error' };
        }

        if (response.status !== 200) {
            return await failure(response);
        }

        const value = parse(await readJson(response));

        return value === undefined ? { status: 'error' } : { status: 'ok', value };
    };

    const write = async (accessToken: string, url: string, body: unknown): Promise<ApiResult<undefined>> => {
        const response = await send(accessToken, url, { method: 'PUT', body });

        if (response === undefined) {
            return { status: 'error' };
        }

        return response.status === 204 ? { status: 'ok', value: undefined } : await failure(response);
    };

    // A path segment from the caller is checked, never interpolated unchecked into a URL.
    const roleUrl = (roleId: string): string | undefined => (SEGMENT.test(roleId) ? `/admin/roles/${roleId}` : undefined);
    const invalid = <T>(): Promise<ApiResult<T>> => Promise.resolve({ status: 'not-found' });

    return Object.freeze({
        listMembers(accessToken, query) {
            const parameters = new URLSearchParams({ page: String(query.page) });

            if (query.search !== undefined && query.search !== '') {
                parameters.set('q', query.search);
            }

            return read(accessToken, `/admin/memberships?${parameters.toString()}`, body => parsePage(body, parseMember));
        },
        setMemberStatus(accessToken, userId, status) {
            return SEGMENT.test(userId)
                ? write(accessToken, `/admin/memberships/${userId}/status`, { status })
                : invalid();
        },
        setMemberLabel(accessToken, userId, label) {
            return SEGMENT.test(userId)
                ? write(accessToken, `/admin/memberships/${userId}/label`, { label })
                : invalid();
        },
        listRoles(accessToken, page) {
            return read(accessToken, `/admin/roles?page=${page}`, body => parsePage(body, parseRoleSummary));
        },
        getRole(accessToken, roleId) {
            const url = roleUrl(roleId);

            return url === undefined ? invalid() : read(accessToken, url, parseRoleDetail);
        },
        listRoleRules(accessToken, roleId, page) {
            const url = roleUrl(roleId);

            return url === undefined ? invalid() : read(accessToken, `${url}/permissions?page=${page}`, body => parsePage(body, parseRule));
        },
        listRoleHolders(accessToken, roleId, page) {
            const url = roleUrl(roleId);

            return url === undefined ? invalid() : read(accessToken, `${url}/assignments?page=${page}`, body => parsePage(body, parseHolder));
        },
    });
};

const failure = async (response: Response): Promise<ApiResult<never>> => {
    switch (response.status) {
        case 401:
            return { status: 'unauthenticated' };
        case 403: {
            const reason = errorReason(await readJson(response));

            return reason === undefined ? { status: 'forbidden' } : { status: 'forbidden', reason };
        }
        case 404:
            return { status: 'not-found' };
        case 409: {
            const reason = errorReason(await readJson(response));

            return reason === undefined ? { status: 'conflict' } : { status: 'conflict', reason };
        }
        default:
            return { status: 'error' };
    }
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
const isCount = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;
const isLabel = (value: unknown): value is string | null => value === null || typeof value === 'string';

const errorReason = (body: unknown): string | undefined =>
    isRecord(body) && typeof body.error === 'string' && body.error.length <= 64 ? body.error : undefined;

/** A page whose every item parses; one malformed item makes the whole page an error rather than a partial view. */
export const parsePage = <T>(value: unknown, parseItem: (item: unknown) => T | undefined): Page<T> | undefined => {
    if (!isRecord(value) || !Array.isArray(value.items) || !isRecord(value.pagination)) {
        return undefined;
    }

    const items: T[] = [];

    for (const raw of value.items as unknown[]) {
        const item = parseItem(raw);

        if (item === undefined) {
            return undefined;
        }

        items.push(item);
    }

    const { page, pageSize, totalItems, totalPages } = value.pagination;

    return isCount(page) && isCount(pageSize) && isCount(totalItems) && isCount(totalPages)
        ? Object.freeze({ items: Object.freeze(items), pagination: Object.freeze({ page, pageSize, totalItems, totalPages }) })
        : undefined;
};

const parseMember = (item: unknown): Member | undefined =>
    isRecord(item) &&
    typeof item.userId === 'string' &&
    item.userId.length > 0 &&
    isLabel(item.label) &&
    (item.status === 'active' || item.status === 'suspended') &&
    isCount(item.createdAtMs)
        ? Object.freeze({ userId: item.userId, label: item.label, status: item.status, createdAtMs: item.createdAtMs })
        : undefined;

const parseRoleSummary = (item: unknown): RoleSummary | undefined =>
    isRecord(item) && typeof item.id === 'string' && typeof item.name === 'string' && isCount(item.allowCount) && isCount(item.denyCount)
        ? Object.freeze({ id: item.id, name: item.name, allowCount: item.allowCount, denyCount: item.denyCount })
        : undefined;

const parseRoleDetail = (item: unknown): RoleDetail | undefined => {
    if (!isRecord(item) || !isRecord(item.scope)) {
        return undefined;
    }

    const scope =
        item.scope.kind === 'customer'
            ? Object.freeze({ kind: 'customer' as const })
            : item.scope.kind === 'tenant' && typeof item.scope.tenantId === 'string'
              ? Object.freeze({ kind: 'tenant' as const, tenantId: item.scope.tenantId })
              : undefined;
    const summary = parseRoleSummary(item);

    return scope !== undefined && summary !== undefined && isCount(item.createdAtMs) && isCount(item.updatedAtMs)
        ? Object.freeze({ ...summary, scope, createdAtMs: item.createdAtMs, updatedAtMs: item.updatedAtMs })
        : undefined;
};

const parseRule = (item: unknown): RoleRule | undefined =>
    isRecord(item) && typeof item.permissionId === 'string' && (item.effect === 'allow' || item.effect === 'deny')
        ? Object.freeze({ permissionId: item.permissionId, effect: item.effect })
        : undefined;

const parseHolder = (item: unknown): RoleHolder | undefined =>
    isRecord(item) &&
    (item.principalKind === 'user' || item.principalKind === 'machine-principal') &&
    typeof item.principalId === 'string' &&
    isLabel(item.label) &&
    isCount(item.createdAtMs)
        ? Object.freeze({
              principalKind: item.principalKind,
              principalId: item.principalId,
              label: item.label,
              createdAtMs: item.createdAtMs,
          })
        : undefined;

/**
 * Binds `AdminApi` to a session: `request` runs one call with a current token (one rejected token is replaced
 * once) and answers `undefined` when no session is left.
 */
export const createAdminClient = (
    api: AdminApi,
    request: <T extends Readonly<{ status: string }>>(call: (accessToken: string) => Promise<T>) => Promise<T | undefined>
): AdminClient => {
    const bound = <Rest extends unknown[], T>(call: (accessToken: string, ...rest: Rest) => Promise<ApiResult<T>>) =>
        async (...rest: Rest): Promise<ApiResult<T>> =>
            (await request(accessToken => call(accessToken, ...rest))) ?? { status: 'unauthenticated' };

    return Object.freeze({
        listMembers: bound(api.listMembers),
        setMemberStatus: bound(api.setMemberStatus),
        setMemberLabel: bound(api.setMemberLabel),
        listRoles: bound(api.listRoles),
        getRole: bound(api.getRole),
        listRoleRules: bound(api.listRoleRules),
        listRoleHolders: bound(api.listRoleHolders),
    });
};
