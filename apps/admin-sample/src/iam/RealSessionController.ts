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
import type { IamApi, SelectionPage } from './IamApi';

/** Why the user is shown a notice; the UI maps each code to French copy. */
export type RealSessionMessage =
    | 'selection-expired'
    | 'session-expired'
    | 'customer-refused'
    | 'switch-refused'
    | 'switch-unchanged'
    | 'invalid-customer'
    | 'unavailable';

export type RealSessionState =
    /** No real session: the simulated demo, or the IAM sign-in button, is shown. */
    | Readonly<{ phase: 'idle'; message?: RealSessionMessage }>
    | Readonly<{ phase: 'restoring' }>
    | Readonly<{ phase: 'selecting'; page?: SelectionPage; busy: boolean; message?: RealSessionMessage }>
    | Readonly<{ phase: 'signed-in'; customerId?: string; busy: boolean; message?: RealSessionMessage }>;

/** The part of the cross-tab coordinator this controller needs. */
export type SessionCoordinatorLike = Readonly<{
    getAccessToken(options?: Readonly<{ rejectedToken?: string }>): Promise<string | undefined>;
    current(): AccessTokenState | undefined;
    setSession(token: AccessTokenState): void;
    clear(): void;
    onChange(listener: (token: AccessTokenState | undefined) => void): () => void;
}>;

export type FlagStorage = Readonly<{
    getItem(key: string): string | null;
    setItem(key: string, value: string): void;
    removeItem(key: string): void;
}>;

export type RealSessionDependencies = Readonly<{
    coordinator: SessionCoordinatorLike;
    api: IamApi;
    /** Holds only the non-secret "this browser chose a real session" flag, so a reload or new tab restores it. */
    storage: FlagStorage;
    pathname: string;
    /** Must equal the server's `IAM_HUMAN_HTTP_SELECTION_PATH` / `IAM_HUMAN_HTTP_SIGNED_IN_PATH`. */
    selectionPath: string;
    signedInPath: string;
    /** Full-page navigation, used to leave for the IAM login redirect. */
    navigate(url: string): void;
    /** History replacement without a reload, used to leave the selection path. */
    replacePath(path: string): void;
}>;

export const REAL_SESSION_FLAG = 'ffs2-iam-sample-real-session';
const LOGIN_START_URL = '/auth/login/start';
const CUSTOMER_ID_PATTERN = /^[0-9]{10}$/;

/**
 * The real-session state machine, free of React and of the DOM so it can be tested with fakes. The access token
 * is only ever held by the coordinator (memory); nothing secret reaches storage. Cross-tab consistency comes from
 * the coordinator: a logout or denied refresh in any tab returns every tab to `idle`.
 */
export class RealSessionController {
    private state: RealSessionState = Object.freeze({ phase: 'idle' });
    private readonly listeners = new Set<() => void>();
    private started = false;

    constructor(private readonly deps: RealSessionDependencies) {}

    readonly getState = (): RealSessionState => this.state;

    readonly subscribe = (listener: () => void): (() => void) => {
        this.listeners.add(listener);

        return () => this.listeners.delete(listener);
    };

    /** Decides the first state from the URL and the stored flag. Safe to call more than once. */
    async start(): Promise<void> {
        if (this.started) {
            return;
        }

        this.started = true;
        this.deps.coordinator.onChange(token => this.handleTokenChange(token));

        if (this.deps.pathname === this.deps.selectionPath) {
            this.set({ phase: 'selecting', busy: true });
            await this.loadSelection(1);

            return;
        }

        if (this.deps.storage.getItem(REAL_SESSION_FLAG) === null) {
            return;
        }

        this.set({ phase: 'restoring' });

        const token = await this.deps.coordinator.getAccessToken();

        if (token === undefined) {
            this.deps.storage.removeItem(REAL_SESSION_FLAG);
            this.set({ phase: 'idle' });

            return;
        }

        this.set({ phase: 'signed-in', ...customerOf(token), busy: false });
    }

    /** Leaves for the IAM login; the flag lets the page restore the session when IAM redirects back. */
    beginLogin(): void {
        this.deps.storage.setItem(REAL_SESSION_FLAG, '1');
        this.deps.navigate(LOGIN_START_URL);
    }

    async loadSelection(page: number): Promise<void> {
        this.set({ phase: 'selecting', busy: true, ...pageOf(this.state) });

        const result = await this.deps.api.listSelection(page);

        if (result.status === 'listed') {
            this.set({ phase: 'selecting', busy: false, page: result.page });
        } else if (result.status === 'unavailable') {
            this.endSelection('selection-expired');
        } else {
            this.set({ phase: 'selecting', busy: false, message: 'unavailable', ...pageOf(this.state) });
        }
    }

    async confirm(customerId?: string): Promise<void> {
        this.set({ phase: 'selecting', busy: true, ...pageOf(this.state) });

        const result = await this.deps.api.confirmSelection(customerId);

        switch (result.status) {
            case 'confirmed':
                this.deps.coordinator.setSession(result.token);
                this.deps.storage.setItem(REAL_SESSION_FLAG, '1');
                this.deps.replacePath(this.deps.signedInPath);
                this.set({ phase: 'signed-in', ...customerOf(result.token.accessToken), busy: false });
                break;
            case 'selection-required':
                this.set({ phase: 'selecting', busy: false, page: result.page });
                break;
            case 'unavailable':
                this.endSelection('selection-expired');
                break;
            case 'denied':
                this.set({ phase: 'selecting', busy: false, message: 'customer-refused', ...pageOf(this.state) });
                break;
            default:
                this.set({ phase: 'selecting', busy: false, message: 'unavailable', ...pageOf(this.state) });
        }
    }

    async cancel(): Promise<void> {
        this.set({ phase: 'selecting', busy: true, ...pageOf(this.state) });
        await this.deps.api.cancelSelection();
        this.endSelection(undefined);
    }

    async switchCustomer(customerId: string): Promise<void> {
        if (this.state.phase !== 'signed-in') {
            return;
        }

        const current = this.state;

        if (!CUSTOMER_ID_PATTERN.test(customerId)) {
            this.set({ ...current, message: 'invalid-customer' });

            return;
        }

        this.set({ ...current, busy: true });

        const result = await this.authenticated(token => this.deps.api.switchCustomer(token, customerId));

        if (result === undefined) {
            this.endSession('session-expired');

            return;
        }

        switch (result.status) {
            case 'switched':
                this.deps.coordinator.setSession(result.token);
                this.set({ phase: 'signed-in', ...customerOf(result.token.accessToken), busy: false });
                break;
            case 'unchanged':
                this.set({ ...current, busy: false, message: 'switch-unchanged' });
                break;
            case 'unauthenticated':
                this.endSession('session-expired');
                break;
            case 'denied':
                this.set({ ...current, busy: false, message: 'switch-refused' });
                break;
            default:
                this.set({ ...current, busy: false, message: 'unavailable' });
        }
    }

    /**
     * Ends the session for every tab. A stale token still lets IAM clear the refresh cookie, so it is used when no
     * fresh one can be had; the local state is cleared whatever IAM answers.
     */
    async signOut(): Promise<void> {
        const token = (await this.deps.coordinator.getAccessToken()) ?? this.deps.coordinator.current()?.accessToken;

        if (token !== undefined) {
            await this.deps.api.logout(token);
        }

        this.deps.coordinator.clear();
        this.endSession(undefined);
    }

    /**
     * Runs a Bearer call for the views. A rejected token is replaced once; when no session is left, every tab
     * returns to the sign-in (`session-expired`) and the call answers `undefined`.
     */
    readonly request = async <T extends Readonly<{ status: string }>>(
        call: (accessToken: string) => Promise<T>
    ): Promise<T | undefined> => {
        const result = await this.authenticated(call);

        // Still refused after the one replacement (or no token at all): the session is gone for every tab.
        if ((result === undefined || result.status === 'unauthenticated') && this.state.phase === 'signed-in') {
            this.deps.coordinator.clear();
            this.endSession('session-expired');
        }

        return result;
    };

    /** A call that needs a Bearer token; one rejected token is replaced once (across tabs) and retried once. */
    private async authenticated<T extends Readonly<{ status: string }>>(
        call: (accessToken: string) => Promise<T>
    ): Promise<T | undefined> {
        const token = await this.deps.coordinator.getAccessToken();

        if (token === undefined) {
            return undefined;
        }

        const first = await call(token);

        if (first.status !== 'unauthenticated') {
            return first;
        }

        const replacement = await this.deps.coordinator.getAccessToken({ rejectedToken: token });

        return replacement === undefined ? undefined : call(replacement);
    }

    private handleTokenChange(token: AccessTokenState | undefined): void {
        if (this.state.phase !== 'signed-in') {
            return;
        }

        if (token === undefined) {
            this.deps.storage.removeItem(REAL_SESSION_FLAG);
            this.set({ phase: 'idle', message: 'session-expired' });
        } else {
            this.set({ ...this.state, ...customerOf(token.accessToken) });
        }
    }

    private endSelection(message: RealSessionMessage | undefined): void {
        this.deps.storage.removeItem(REAL_SESSION_FLAG);
        this.deps.replacePath(this.deps.signedInPath);
        this.set(message === undefined ? { phase: 'idle' } : { phase: 'idle', message });
    }

    private endSession(message: RealSessionMessage | undefined): void {
        this.deps.storage.removeItem(REAL_SESSION_FLAG);
        this.set(message === undefined ? { phase: 'idle' } : { phase: 'idle', message });
    }

    private set(state: RealSessionState): void {
        this.state = Object.freeze(state);

        for (const listener of this.listeners) {
            listener();
        }
    }
}

const pageOf = (state: RealSessionState): Readonly<{ page?: SelectionPage }> =>
    state.phase === 'selecting' && state.page !== undefined ? { page: state.page } : {};

/**
 * Display only: reads `cid` from the token payload to label the session. The token is not verified here (the
 * server does that on every call), so the value must never drive an authorization decision in the SPA.
 */
export const readCustomerIdForDisplay = (accessToken: string): string | undefined => {
    try {
        const payload = accessToken.split('.')[1];

        if (payload === undefined) {
            return undefined;
        }

        const padded = payload.replace(/-/g, '+').replace(/_/g, '/');
        const json = new TextDecoder().decode(Uint8Array.from(atob(padded), character => character.charCodeAt(0)));
        const claims: unknown = JSON.parse(json);
        const customerId = (claims as { cid?: unknown } | null)?.cid;

        return typeof customerId === 'string' && customerId.length > 0 && customerId.length <= 64 ? customerId : undefined;
    } catch {
        return undefined;
    }
};

const customerOf = (accessToken: string): Readonly<{ customerId?: string }> => {
    const customerId = readCustomerIdForDisplay(accessToken);

    return customerId === undefined ? {} : { customerId };
};
