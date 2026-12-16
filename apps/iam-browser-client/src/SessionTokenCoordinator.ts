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

/** A short-lived IAM access token. It lives in memory only and is never written to any storage. */
export type AccessTokenState = Readonly<{ accessToken: string; expiresAtMs: number }>;

export type RefreshOutcome =
    | Readonly<{ status: 'refreshed'; token: AccessTokenState }>
    /** IAM refused the refresh credential: there is no usable session (or a transient failure it cannot tell apart). */
    | Readonly<{ status: 'denied' }>
    /** Network failure or an unexpected response; nothing is known about the credential. */
    | Readonly<{ status: 'unavailable' }>;

/** The subset of `navigator.locks` that is used. */
export type LockManagerLike = {
    request<T>(name: string, options: { readonly mode: 'exclusive' }, callback: () => Promise<T>): Promise<T>;
};

/** The subset of `BroadcastChannel` that is used. */
export type ChannelLike = {
    postMessage(message: unknown): void;
    onmessage: ((event: { readonly data: unknown }) => void) | null;
    close(): void;
};

export type SessionTokenCoordinatorOptions = Readonly<{
    locks: LockManagerLike;
    channel: ChannelLike;
    /** Performs the single `POST /auth/refresh`; it is only ever called while this tab holds the cross-tab lock. */
    refresh: () => Promise<RefreshOutcome>;
    now: () => number;
    /** Starts a timer and returns its canceller. */
    setTimer: (callback: () => void, delayMs: number) => () => void;
    lockName?: string;
    /** A token expiring within this margin is treated as stale, absorbing client/server clock skew. */
    freshnessMarginMs?: number;
    /** How long a tab that must refresh waits for a peer to hand over a token it already holds. */
    peerReplyTimeoutMs?: number;
    /** After a denied or unavailable refresh, further refresh attempts are suppressed for this long. */
    failureCooldownMs?: number;
}>;

type Message =
    /** A token obtained by a refresh or handed over by a peer: adopted only if newer than the current one. */
    | Readonly<{ type: 'token'; token: AccessTokenState }>
    /** A new session (login, customer switch): always replaces whatever a tab holds. */
    | Readonly<{ type: 'session'; token: AccessTokenState }>
    | Readonly<{ type: 'signed-out' }>
    | Readonly<{ type: 'request-token'; rejectedToken?: string }>;

const MAX_TOKEN_LENGTH = 16_384;
const DEFAULT_LOCK_NAME = 'ffs2-iam-refresh';

/**
 * Keeps exactly one refresh rotation in flight across every tab of one origin. The server consumes each refresh
 * credential once and treats a replay as a compromise (its session is revoked), so two tabs must never present
 * the same credential. A tab that needs a token therefore (1) takes an exclusive Web Lock, (2) re-checks whether
 * a peer already refreshed while it waited, (3) asks peers for a token they hold, and only then (4) refreshes and
 * broadcasts the result. Tokens move between tabs through a same-origin BroadcastChannel and stay in memory.
 *
 * A refresh whose response is lost (tab closed, network drop) cannot be recovered: the credential was consumed, so
 * the next attempt is a replay and the user signs in again. That is the approved policy; there is no grace window.
 */
export class SessionTokenCoordinator {
    private token: AccessTokenState | undefined;
    private lastFailureAtMs: number | undefined;
    private inFlight: Promise<string | undefined> | undefined;
    private peerWaiter: (() => void) | undefined;
    private readonly listeners = new Set<(token: AccessTokenState | undefined) => void>();
    private readonly lockName: string;
    private readonly freshnessMarginMs: number;
    private readonly peerReplyTimeoutMs: number;
    private readonly failureCooldownMs: number;

    constructor(private readonly options: SessionTokenCoordinatorOptions) {
        this.lockName = options.lockName ?? DEFAULT_LOCK_NAME;
        this.freshnessMarginMs = options.freshnessMarginMs ?? 30_000;
        this.peerReplyTimeoutMs = options.peerReplyTimeoutMs ?? 250;
        this.failureCooldownMs = options.failureCooldownMs ?? 5_000;

        for (const [name, value] of [
            ['freshnessMarginMs', this.freshnessMarginMs],
            ['peerReplyTimeoutMs', this.peerReplyTimeoutMs],
            ['failureCooldownMs', this.failureCooldownMs],
        ] as const) {
            if (!Number.isSafeInteger(value) || value < 0) {
                throw new RangeError(`${name} must be a non-negative integer.`);
            }
        }

        options.channel.onmessage = event => this.handleMessage(event.data);
    }

    /** The token held by this tab, fresh or not. */
    current(): AccessTokenState | undefined {
        return this.token;
    }

    /** Subscribes to token changes in this tab (including those received from other tabs). */
    onChange(listener: (token: AccessTokenState | undefined) => void): () => void {
        this.listeners.add(listener);

        return () => this.listeners.delete(listener);
    }

    /**
     * A token that is fresh now, refreshing at most once across all tabs when necessary; `undefined` when there is
     * no usable session. Pass the token an API rejected as `rejectedToken` so it is replaced even if it still looks
     * fresh — unless a peer already replaced it, in which case no new rotation happens.
     */
    async getAccessToken(options: Readonly<{ rejectedToken?: string }> = {}): Promise<string | undefined> {
        const usable = this.freshToken(options.rejectedToken);

        if (usable !== undefined) {
            return usable.accessToken;
        }

        if (this.inCooldown()) {
            return undefined;
        }

        this.inFlight ??= this.options.locks
            .request(this.lockName, { mode: 'exclusive' }, () => this.renewUnderLock(options.rejectedToken))
            .finally(() => {
                this.inFlight = undefined;
            });

        return this.inFlight;
    }

    /** Records a session created in this tab (login, selection confirmation, customer switch) and tells the others. */
    setSession(token: AccessTokenState): void {
        assertToken(token);
        this.lastFailureAtMs = undefined;
        this.replaceToken(token);
        this.broadcast({ type: 'session', token });
    }

    /** Forgets the session in every tab (logout). It does not call IAM; the caller does. */
    clear(): void {
        this.replaceToken(undefined);
        this.broadcast({ type: 'signed-out' });
    }

    close(): void {
        this.options.channel.onmessage = null;
        this.options.channel.close();
    }

    private async renewUnderLock(rejectedToken: string | undefined): Promise<string | undefined> {
        // A peer may have refreshed while this tab waited for the lock.
        const refreshedByPeer = this.freshToken(rejectedToken);

        if (refreshedByPeer !== undefined) {
            return refreshedByPeer.accessToken;
        }

        if (this.inCooldown()) {
            return undefined;
        }

        // The peer's broadcast can still be in flight when the lock is granted, and a freshly opened tab holds
        // nothing: ask before spending the single-use credential.
        const handedOver = await this.askPeers(rejectedToken);

        if (handedOver !== undefined) {
            return handedOver.accessToken;
        }

        let outcome: RefreshOutcome;

        try {
            outcome = await this.options.refresh();
        } catch {
            outcome = { status: 'unavailable' };
        }

        if (outcome.status === 'refreshed') {
            assertToken(outcome.token);
            this.lastFailureAtMs = undefined;
            this.replaceToken(outcome.token);
            this.broadcast({ type: 'token', token: outcome.token });

            return outcome.token.accessToken;
        }

        this.lastFailureAtMs = this.options.now();

        if (outcome.status === 'denied') {
            this.replaceToken(undefined);
            this.broadcast({ type: 'signed-out' });
        }

        return undefined;
    }

    private askPeers(rejectedToken: string | undefined): Promise<AccessTokenState | undefined> {
        return new Promise(resolve => {
            let cancelTimer: () => void = () => undefined;
            const finish = (): void => {
                cancelTimer();
                this.peerWaiter = undefined;
                resolve(this.freshToken(rejectedToken));
            };

            this.peerWaiter = finish;
            cancelTimer = this.options.setTimer(finish, this.peerReplyTimeoutMs);
            this.broadcast(rejectedToken === undefined ? { type: 'request-token' } : { type: 'request-token', rejectedToken });
        });
    }

    private handleMessage(data: unknown): void {
        const message = readMessage(data);

        if (message === undefined) {
            return;
        }

        switch (message.type) {
            case 'session':
                this.lastFailureAtMs = undefined;
                this.replaceToken(message.token);
                break;
            case 'token':
                if (this.token === undefined || message.token.expiresAtMs > this.token.expiresAtMs) {
                    this.lastFailureAtMs = undefined;
                    this.replaceToken(message.token);
                }

                this.peerWaiter?.();
                break;
            case 'signed-out':
                this.lastFailureAtMs = this.options.now();
                this.replaceToken(undefined);
                this.peerWaiter?.();
                break;
            case 'request-token': {
                const usable = this.freshToken(message.rejectedToken);

                if (usable !== undefined) {
                    this.broadcast({ type: 'token', token: usable });
                }

                break;
            }
        }
    }

    private freshToken(rejectedToken: string | undefined): AccessTokenState | undefined {
        const token = this.token;

        return token !== undefined &&
            token.accessToken !== rejectedToken &&
            token.expiresAtMs - this.freshnessMarginMs > this.options.now()
            ? token
            : undefined;
    }

    private inCooldown(): boolean {
        return this.lastFailureAtMs !== undefined && this.options.now() - this.lastFailureAtMs < this.failureCooldownMs;
    }

    private replaceToken(token: AccessTokenState | undefined): void {
        this.token = token;

        for (const listener of this.listeners) {
            listener(token);
        }
    }

    private broadcast(message: Message): void {
        this.options.channel.postMessage(message);
    }
}

const isTokenState = (value: unknown): value is AccessTokenState =>
    value !== null &&
    typeof value === 'object' &&
    typeof (value as AccessTokenState).accessToken === 'string' &&
    (value as AccessTokenState).accessToken.length > 0 &&
    (value as AccessTokenState).accessToken.length <= MAX_TOKEN_LENGTH &&
    Number.isSafeInteger((value as AccessTokenState).expiresAtMs);

const assertToken = (token: AccessTokenState): void => {
    if (!isTokenState(token)) {
        throw new TypeError('Access token state is invalid.');
    }
};

/** Anything that is not exactly one of the known shapes is ignored. */
const readMessage = (data: unknown): Message | undefined => {
    if (data === null || typeof data !== 'object') {
        return undefined;
    }

    const candidate = data as Record<string, unknown>;

    switch (candidate.type) {
        case 'token':
        case 'session':
            return isTokenState(candidate.token)
                ? Object.freeze({ type: candidate.type, token: candidate.token })
                : undefined;
        case 'signed-out':
            return Object.freeze({ type: 'signed-out' });
        case 'request-token':
            return candidate.rejectedToken === undefined
                ? Object.freeze({ type: 'request-token' })
                : typeof candidate.rejectedToken === 'string'
                  ? Object.freeze({ type: 'request-token', rejectedToken: candidate.rejectedToken })
                  : undefined;
        default:
            return undefined;
    }
};
