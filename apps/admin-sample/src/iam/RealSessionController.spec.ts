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
import { describe, expect, it, vi } from 'vitest';
import type { ConfirmResult, IamApi, SelectionPage, SwitchResult } from './IamApi';
import {
    REAL_SESSION_FLAG,
    RealSessionController,
    readCustomerIdForDisplay,
    type RealSessionDependencies,
    type SessionCoordinatorLike,
} from './RealSessionController';

const b64 = (value: unknown): string => btoa(JSON.stringify(value)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const tokenFor = (customerId: string, suffix = 'a'): string => `${b64({ alg: 'RS256' })}.${b64({ cid: customerId })}.${suffix}`;
const ALPHA_TOKEN = tokenFor('1000000001');
const BETA_TOKEN: AccessTokenState = { accessToken: tokenFor('1000000002'), expiresAtMs: 99 };
const PAGE: SelectionPage = {
    items: [{ id: '1000000001', label: 'Alpha' }],
    pagination: { page: 1, pageSize: 25, totalItems: 1, totalPages: 1 },
};

describe('RealSessionController', () => {
    it('stays idle, touching neither IAM nor the coordinator, when no real session was chosen', async () => {
        const { controller, coordinator, api } = setup();

        await controller.start();

        expect(controller.getState()).toEqual({ phase: 'idle' });
        expect(coordinator.getAccessToken).not.toHaveBeenCalled();
        expect(api.listSelection).not.toHaveBeenCalled();
    });

    it('records the flag and leaves for the IAM login on beginLogin', () => {
        const { controller, storage, navigate } = setup();

        controller.beginLogin();

        expect(storage.data.get(REAL_SESSION_FLAG)).toBe('1');
        expect(navigate).toHaveBeenCalledExactlyOnceWith('/auth/login/start');
    });

    it('restores the session through the coordinator when the flag is set, and forgets the flag when it cannot', async () => {
        const restored = setup({ flag: true, token: ALPHA_TOKEN });

        await restored.controller.start();
        expect(restored.controller.getState()).toEqual({ phase: 'signed-in', customerId: '1000000001', busy: false });

        const lost = setup({ flag: true });
        await lost.controller.start();
        expect(lost.controller.getState()).toEqual({ phase: 'idle' });
        expect(lost.storage.data.has(REAL_SESSION_FLAG)).toBe(false);
    });

    it('loads the pending selection on the selection path and ends it when the context is gone', async () => {
        const pending = setup({ pathname: '/select-customer' });
        await pending.controller.start();
        expect(pending.controller.getState()).toEqual({ phase: 'selecting', busy: false, page: PAGE });
        expect(pending.api.listSelection).toHaveBeenCalledExactlyOnceWith(1);

        const gone = setup({ pathname: '/select-customer', list: { status: 'unavailable' } });
        await gone.controller.start();
        expect(gone.controller.getState()).toEqual({ phase: 'idle', message: 'selection-expired' });
        expect(gone.replacePath).toHaveBeenCalledWith('/');
    });

    it('turns a confirmed selection into a signed-in session shared with the other tabs', async () => {
        const { controller, coordinator, storage, replacePath, api } = setup({
            pathname: '/select-customer',
            confirm: { status: 'confirmed', token: { accessToken: ALPHA_TOKEN, expiresAtMs: 50 } },
        });
        await controller.start();

        await controller.confirm('1000000001');

        expect(api.confirmSelection).toHaveBeenCalledExactlyOnceWith('1000000001');
        expect(coordinator.setSession).toHaveBeenCalledExactlyOnceWith({ accessToken: ALPHA_TOKEN, expiresAtMs: 50 });
        expect(storage.data.get(REAL_SESSION_FLAG)).toBe('1');
        expect(replacePath).toHaveBeenCalledWith('/');
        expect(controller.getState()).toEqual({ phase: 'signed-in', customerId: '1000000001', busy: false });
    });

    it('keeps the selection open on a refusal or a new page, and ends it when the context expired', async () => {
        const denied = setup({ pathname: '/select-customer', confirm: { status: 'denied' } });
        await denied.controller.start();
        await denied.controller.confirm('1000000009');
        expect(denied.controller.getState()).toEqual({ phase: 'selecting', busy: false, message: 'customer-refused', page: PAGE });
        expect(denied.coordinator.setSession).not.toHaveBeenCalled();

        const required = setup({ pathname: '/select-customer', confirm: { status: 'selection-required', page: PAGE } });
        await required.controller.start();
        await required.controller.confirm();
        expect(required.controller.getState()).toEqual({ phase: 'selecting', busy: false, page: PAGE });

        const expired = setup({ pathname: '/select-customer', confirm: { status: 'unavailable' } });
        await expired.controller.start();
        await expired.controller.confirm();
        expect(expired.controller.getState()).toEqual({ phase: 'idle', message: 'selection-expired' });
    });

    it('cancels the pending selection and returns to idle', async () => {
        const { controller, api, storage, replacePath } = setup({ pathname: '/select-customer' });
        await controller.start();

        await controller.cancel();

        expect(api.cancelSelection).toHaveBeenCalledOnce();
        expect(controller.getState()).toEqual({ phase: 'idle' });
        expect(storage.data.has(REAL_SESSION_FLAG)).toBe(false);
        expect(replacePath).toHaveBeenCalledWith('/');
    });

    it('switches customer with the current token and shares the new session', async () => {
        const { controller, coordinator, api } = setup({ flag: true, token: ALPHA_TOKEN, switchResult: { status: 'switched', token: BETA_TOKEN } });
        await controller.start();

        await controller.switchCustomer('1000000002');

        expect(api.switchCustomer).toHaveBeenCalledExactlyOnceWith(ALPHA_TOKEN, '1000000002');
        expect(coordinator.setSession).toHaveBeenCalledExactlyOnceWith(BETA_TOKEN);
        expect(controller.getState()).toEqual({ phase: 'signed-in', customerId: '1000000002', busy: false });
    });

    it('refuses a malformed customer id without calling IAM and reports refusals and no-ops', async () => {
        const { controller, api } = setup({ flag: true, token: ALPHA_TOKEN });
        await controller.start();

        await controller.switchCustomer('abc');
        expect(controller.getState()).toMatchObject({ phase: 'signed-in', message: 'invalid-customer' });
        expect(api.switchCustomer).not.toHaveBeenCalled();

        api.switchCustomer.mockResolvedValueOnce({ status: 'denied' });
        await controller.switchCustomer('1000000002');
        expect(controller.getState()).toMatchObject({ phase: 'signed-in', busy: false, message: 'switch-refused' });

        api.switchCustomer.mockResolvedValueOnce({ status: 'unchanged' });
        await controller.switchCustomer('1000000001');
        expect(controller.getState()).toMatchObject({ message: 'switch-unchanged' });

        api.switchCustomer.mockResolvedValueOnce({ status: 'error' });
        await controller.switchCustomer('1000000002');
        expect(controller.getState()).toMatchObject({ message: 'unavailable' });
    });

    it('replaces a rejected token once through the coordinator and retries, then gives up', async () => {
        const retried = setup({ flag: true, token: ALPHA_TOKEN, replacement: BETA_TOKEN.accessToken });
        await retried.controller.start();
        retried.api.switchCustomer.mockResolvedValueOnce({ status: 'unauthenticated' }).mockResolvedValueOnce({ status: 'unchanged' });

        await retried.controller.switchCustomer('1000000002');

        expect(retried.coordinator.getAccessToken).toHaveBeenLastCalledWith({ rejectedToken: ALPHA_TOKEN });
        expect(retried.api.switchCustomer).toHaveBeenNthCalledWith(2, BETA_TOKEN.accessToken, '1000000002');

        const hopeless = setup({ flag: true, token: ALPHA_TOKEN });
        await hopeless.controller.start();
        hopeless.api.switchCustomer.mockResolvedValue({ status: 'unauthenticated' });
        hopeless.coordinator.getAccessToken.mockResolvedValueOnce(ALPHA_TOKEN).mockResolvedValueOnce(undefined);

        await hopeless.controller.switchCustomer('1000000002');

        expect(hopeless.controller.getState()).toEqual({ phase: 'idle', message: 'session-expired' });
        expect(hopeless.storage.data.has(REAL_SESSION_FLAG)).toBe(false);
    });

    it('runs view requests with the session token and ends every tab when the token stays refused', async () => {
        const live = setup({ flag: true, token: ALPHA_TOKEN, replacement: BETA_TOKEN.accessToken });
        await live.controller.start();
        const call = vi.fn(async (token: string) => ({ status: token === ALPHA_TOKEN ? 'unauthenticated' : 'ok' }));

        await expect(live.controller.request(call)).resolves.toEqual({ status: 'ok' });
        expect(call).toHaveBeenNthCalledWith(1, ALPHA_TOKEN);
        expect(call).toHaveBeenNthCalledWith(2, BETA_TOKEN.accessToken);
        expect(live.controller.getState()).toMatchObject({ phase: 'signed-in' });

        const refused = setup({ flag: true, token: ALPHA_TOKEN, replacement: BETA_TOKEN.accessToken });
        await refused.controller.start();

        await expect(refused.controller.request(async () => ({ status: 'unauthenticated' }))).resolves.toEqual({ status: 'unauthenticated' });
        expect(refused.coordinator.clear).toHaveBeenCalledOnce();
        expect(refused.controller.getState()).toEqual({ phase: 'idle', message: 'session-expired' });
        expect(refused.storage.data.has(REAL_SESSION_FLAG)).toBe(false);

        const none = setup({ flag: true, token: ALPHA_TOKEN });
        await none.controller.start();
        none.coordinator.getAccessToken.mockResolvedValueOnce(undefined);

        await expect(none.controller.request(async () => ({ status: 'ok' }))).resolves.toBeUndefined();
        expect(none.controller.getState()).toEqual({ phase: 'idle', message: 'session-expired' });
    });

    it('signs out for every tab, using a stale token when no fresh one exists and skipping IAM with none', async () => {
        const fresh = setup({ flag: true, token: ALPHA_TOKEN });
        await fresh.controller.start();
        await fresh.controller.signOut();
        expect(fresh.api.logout).toHaveBeenCalledExactlyOnceWith(ALPHA_TOKEN);
        expect(fresh.coordinator.clear).toHaveBeenCalledOnce();
        expect(fresh.controller.getState()).toEqual({ phase: 'idle' });
        expect(fresh.storage.data.has(REAL_SESSION_FLAG)).toBe(false);

        const stale = setup({ flag: true, token: ALPHA_TOKEN });
        await stale.controller.start();
        stale.coordinator.getAccessToken.mockResolvedValueOnce(undefined);
        stale.coordinator.current.mockReturnValue({ accessToken: 'stale', expiresAtMs: 1 });
        await stale.controller.signOut();
        expect(stale.api.logout).toHaveBeenCalledWith('stale');

        const none = setup();
        await none.controller.signOut();
        expect(none.api.logout).not.toHaveBeenCalled();
        expect(none.coordinator.clear).toHaveBeenCalledOnce();
    });

    it('follows the other tabs: a sign-out returns to idle and a customer switch updates the label', async () => {
        const { controller, coordinator, storage } = setup({ flag: true, token: ALPHA_TOKEN });
        await controller.start();

        coordinator.emit(BETA_TOKEN);
        expect(controller.getState()).toEqual({ phase: 'signed-in', customerId: '1000000002', busy: false });

        coordinator.emit(undefined);
        expect(controller.getState()).toEqual({ phase: 'idle', message: 'session-expired' });
        expect(storage.data.has(REAL_SESSION_FLAG)).toBe(false);
    });

    it('notifies subscribers of every state change', async () => {
        const { controller } = setup({ flag: true, token: ALPHA_TOKEN });
        const listener = vi.fn();
        controller.subscribe(listener);

        await controller.start();

        expect(listener).toHaveBeenCalledTimes(2); // restoring, then signed-in
    });
});

describe('readCustomerIdForDisplay', () => {
    it('reads cid from the payload and ignores anything malformed', () => {
        expect(readCustomerIdForDisplay(ALPHA_TOKEN)).toBe('1000000001');
        expect(readCustomerIdForDisplay('nodots')).toBeUndefined();
        expect(readCustomerIdForDisplay('a.!!!.c')).toBeUndefined();
        expect(readCustomerIdForDisplay(`a.${b64({ cid: 5 })}.c`)).toBeUndefined();
        expect(readCustomerIdForDisplay(`a.${b64({})}.c`)).toBeUndefined();
    });
});

type SetupOptions = {
    readonly pathname?: string;
    readonly flag?: boolean;
    readonly token?: string;
    readonly replacement?: string;
    readonly list?: { status: 'listed'; page: SelectionPage } | { status: 'unavailable' } | { status: 'error' };
    readonly confirm?: ConfirmResult;
    readonly switchResult?: SwitchResult;
};

const setup = (options: SetupOptions = {}) => {
    const data = new Map<string, string>(options.flag === true ? [[REAL_SESSION_FLAG, '1']] : []);
    const storage = {
        data,
        getItem: (key: string) => data.get(key) ?? null,
        setItem: (key: string, value: string) => void data.set(key, value),
        removeItem: (key: string) => void data.delete(key),
    };
    let listener: ((token: AccessTokenState | undefined) => void) | undefined;
    const getAccessToken = vi.fn(async (call?: { rejectedToken?: string }): Promise<string | undefined> =>
        call?.rejectedToken === undefined ? options.token : options.replacement
    );
    const coordinator = {
        getAccessToken,
        current: vi.fn((): AccessTokenState | undefined => undefined),
        setSession: vi.fn(),
        clear: vi.fn(),
        onChange: vi.fn((next: (token: AccessTokenState | undefined) => void) => {
            listener = next;

            return () => undefined;
        }),
        emit: (token: AccessTokenState | undefined) => listener?.(token),
    };
    const api = {
        listSelection: vi.fn(async () => options.list ?? { status: 'listed', page: PAGE }),
        confirmSelection: vi.fn(async (): Promise<ConfirmResult> => options.confirm ?? { status: 'error' }),
        cancelSelection: vi.fn(async () => true),
        switchCustomer: vi.fn(async (): Promise<SwitchResult> => options.switchResult ?? { status: 'error' }),
        logout: vi.fn(async () => ({ status: 'logged-out' as const })),
    };
    const navigate = vi.fn();
    const replacePath = vi.fn();
    const controller = new RealSessionController({
        coordinator: coordinator as unknown as SessionCoordinatorLike,
        api: api as unknown as IamApi,
        storage,
        pathname: options.pathname ?? '/',
        selectionPath: '/select-customer',
        signedInPath: '/',
        navigate,
        replacePath,
    } satisfies RealSessionDependencies);

    return { controller, coordinator, api, storage, navigate, replacePath };
};
