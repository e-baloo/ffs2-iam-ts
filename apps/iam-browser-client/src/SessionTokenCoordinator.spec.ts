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

import { afterEach, describe, expect, it, vi } from 'vitest';
import { createBrowserSessionCoordinator, refreshViaIam } from './BrowserSessionCoordinator';
import {
    SessionTokenCoordinator,
    type AccessTokenState,
    type ChannelLike,
    type LockManagerLike,
    type RefreshOutcome,
} from './SessionTokenCoordinator';

const T1: AccessTokenState = { accessToken: 'token-1', expiresAtMs: 3_600_000 };
const T2: AccessTokenState = { accessToken: 'token-2', expiresAtMs: 3_660_000 };

afterEach(() => {
    vi.unstubAllGlobals();
});

describe('SessionTokenCoordinator', () => {
    it('lets only one of two cold tabs spend the refresh credential and hands the token to the other', async () => {
        const world = createWorld();
        const a = world.tab(() => Promise.resolve(refreshed(T1)));
        const b = world.tab(() => Promise.resolve(refreshed(T2)));

        const first = a.coordinator.getAccessToken();
        const second = b.coordinator.getAccessToken();
        await world.settle();
        world.timers.advance(250);

        expect(await first).toBe('token-1');
        expect(await second).toBe('token-1');
        expect(a.refresh).toHaveBeenCalledOnce();
        expect(b.refresh).not.toHaveBeenCalled();
    });

    it('adopts a token a peer already holds without any refresh, so a new tab does not rotate the credential', async () => {
        const world = createWorld();
        const a = world.tab(() => Promise.resolve(refreshed(T2)));
        const b = world.tab(() => Promise.resolve(refreshed(T2)));
        a.coordinator.setSession(T1);

        const token = b.coordinator.getAccessToken();
        await world.settle();

        expect(await token).toBe('token-1');
        expect(a.refresh).not.toHaveBeenCalled();
        expect(b.refresh).not.toHaveBeenCalled();
        expect(world.timers.pending()).toBe(0);
    });

    it('replaces a rejected token exactly once across tabs', async () => {
        const world = createWorld();
        const a = world.tab(() => Promise.resolve(refreshed(T2)));
        const b = world.tab(() => Promise.resolve(refreshed({ accessToken: 'token-3', expiresAtMs: 3_700_000 })));
        a.coordinator.setSession(T1);
        await world.settle();

        const fromA = a.coordinator.getAccessToken({ rejectedToken: 'token-1' });
        const fromB = b.coordinator.getAccessToken({ rejectedToken: 'token-1' });
        await world.settle();
        world.timers.advance(250);

        expect(await fromA).toBe('token-2');
        expect(await fromB).toBe('token-2');
        expect(a.refresh.mock.calls.length + b.refresh.mock.calls.length).toBe(1);
    });

    it('shares one in-flight refresh between concurrent calls in the same tab', async () => {
        const world = createWorld();
        const a = world.tab(() => Promise.resolve(refreshed(T1)));

        const calls = [a.coordinator.getAccessToken(), a.coordinator.getAccessToken(), a.coordinator.getAccessToken()];
        await world.settle();
        world.timers.advance(250);

        expect(await Promise.all(calls)).toEqual(['token-1', 'token-1', 'token-1']);
        expect(a.refresh).toHaveBeenCalledOnce();
    });

    it('refreshes again once the token is within the freshness margin of its expiry', async () => {
        const world = createWorld();
        const a = world.tab(() => Promise.resolve(refreshed(T2)));
        a.coordinator.setSession(T1);

        world.clock.now = T1.expiresAtMs - 30_001;
        expect(await a.coordinator.getAccessToken()).toBe('token-1');

        world.clock.now = T1.expiresAtMs - 30_000;
        const next = a.coordinator.getAccessToken();
        await world.settle();
        world.timers.advance(250);

        expect(await next).toBe('token-2');
    });

    it('signs every tab out on a denial and suppresses refresh storms until the cooldown elapses', async () => {
        const world = createWorld();
        const a = world.tab(() => Promise.resolve<RefreshOutcome>({ status: 'denied' }));
        const b = world.tab(() => Promise.resolve(refreshed(T2)));
        b.coordinator.setSession(T1);
        await world.settle();
        const seenByB: Array<AccessTokenState | undefined> = [];
        b.coordinator.onChange(token => seenByB.push(token));
        world.clock.now = T1.expiresAtMs; // A holds nothing; B's token is expired but still held

        const first = a.coordinator.getAccessToken();
        await world.settle();
        world.timers.advance(250);

        expect(await first).toBeUndefined();
        await world.settle();
        expect(seenByB).toEqual([undefined]);
        expect(b.coordinator.current()).toBeUndefined();

        // Inside the cooldown neither tab calls IAM again.
        expect(await a.coordinator.getAccessToken()).toBeUndefined();
        expect(await b.coordinator.getAccessToken()).toBeUndefined();
        expect(a.refresh).toHaveBeenCalledOnce();
        expect(b.refresh).not.toHaveBeenCalled();

        world.clock.now += 5_000;
        const retry = a.coordinator.getAccessToken();
        await world.settle();
        world.timers.advance(250);
        await retry;
        expect(a.refresh).toHaveBeenCalledTimes(2);
    });

    it('keeps the session on an unavailable refresh, without telling other tabs they are signed out', async () => {
        const world = createWorld();
        const a = world.tab(() => Promise.resolve<RefreshOutcome>({ status: 'unavailable' }));
        const b = world.tab(() => Promise.resolve(refreshed(T2)));
        b.coordinator.setSession(T1);
        await world.settle();
        world.clock.now = T1.expiresAtMs;

        const result = a.coordinator.getAccessToken();
        await world.settle();
        world.timers.advance(250);

        expect(await result).toBeUndefined();
        await world.settle();
        expect(b.coordinator.current()).toEqual(T1);
    });

    it('treats a throwing refresh as unavailable', async () => {
        const world = createWorld();
        const a = world.tab(() => Promise.reject(new Error('boom')));

        const result = a.coordinator.getAccessToken();
        await world.settle();
        world.timers.advance(250);

        expect(await result).toBeUndefined();
    });

    it('propagates a new session even when it expires earlier, and a logout to every tab', async () => {
        const world = createWorld();
        const a = world.tab(() => Promise.resolve(refreshed(T2)));
        const b = world.tab(() => Promise.resolve(refreshed(T2)));
        a.coordinator.setSession(T2);
        await world.settle();
        expect(b.coordinator.current()).toEqual(T2);

        a.coordinator.setSession(T1); // customer switch: earlier expiry, still the new session
        await world.settle();
        expect(b.coordinator.current()).toEqual(T1);

        a.coordinator.clear();
        await world.settle();
        expect(a.coordinator.current()).toBeUndefined();
        expect(b.coordinator.current()).toBeUndefined();
    });

    it('never adopts an older token over a newer one, and ignores malformed or unknown messages', async () => {
        const world = createWorld();
        const a = world.tab(() => Promise.resolve(refreshed(T2)));
        const intruder = world.hub.create();
        a.coordinator.setSession(T2);

        for (const message of [
            { type: 'token', token: T1 },
            { type: 'token', token: { accessToken: '', expiresAtMs: 1 } },
            { type: 'token', token: { accessToken: 'x', expiresAtMs: 1.5 } },
            { type: 'session', token: { accessToken: 5, expiresAtMs: 1 } },
            { type: 'unknown' },
            { type: 'request-token', rejectedToken: 7 },
            'text',
            null,
        ]) {
            intruder.postMessage(message);
        }

        await world.settle();
        expect(a.coordinator.current()).toEqual(T2);
    });

    it('does not hand a rejected token to a peer asking for a replacement', async () => {
        const world = createWorld();
        const a = world.tab(() => Promise.resolve(refreshed(T1)));
        const b = world.tab(() => Promise.resolve(refreshed(T2)));
        a.coordinator.setSession(T1);
        await world.settle();
        b.coordinator.setSession(T1);
        await world.settle();

        const result = b.coordinator.getAccessToken({ rejectedToken: 'token-1' });
        await world.settle();
        world.timers.advance(250);

        expect(await result).toBe('token-2');
        expect(b.refresh).toHaveBeenCalledOnce();
    });

    it('rejects an invalid session token and invalid tuning', () => {
        const world = createWorld();
        const a = world.tab(() => Promise.resolve(refreshed(T1)));

        expect(() => a.coordinator.setSession({ accessToken: '', expiresAtMs: 1 })).toThrow(TypeError);
        expect(
            () =>
                new SessionTokenCoordinator({
                    locks: world.locks,
                    channel: world.hub.create(),
                    refresh: () => Promise.resolve(refreshed(T1)),
                    now: () => 0,
                    setTimer: () => () => undefined,
                    peerReplyTimeoutMs: -1,
                })
        ).toThrow(RangeError);
    });
});

describe('refreshViaIam', () => {
    it('posts an empty JSON body with the same-origin cookie and parses the new access token', async () => {
        const fetchFunction = vi.fn(async () => json(200, { accessToken: 'new-token', accessTokenExpiresAtMs: 5_000 }));

        await expect(refreshViaIam(fetchFunction as unknown as typeof fetch)).resolves.toEqual({
            status: 'refreshed',
            token: { accessToken: 'new-token', expiresAtMs: 5_000 },
        });
        expect(fetchFunction).toHaveBeenCalledExactlyOnceWith('/auth/refresh', {
            method: 'POST',
            credentials: 'same-origin',
            cache: 'no-store',
            headers: { 'content-type': 'application/json' },
            body: '{}',
        });
    });

    it('maps 401 to a denial and everything else to unavailable', async () => {
        const outcome = (response: () => Promise<Response>) => refreshViaIam(vi.fn(response) as unknown as typeof fetch);

        await expect(outcome(async () => json(401, { error: 'refresh-unavailable' }))).resolves.toEqual({ status: 'denied' });

        for (const response of [
            async () => json(503, { error: 'unavailable' }),
            async () => json(403, { error: 'origin-not-allowed' }),
            async () => json(200, { accessToken: 'x' }),
            async () => json(200, { accessToken: '', accessTokenExpiresAtMs: 1 }),
            async () => json(200, { accessToken: 'x', accessTokenExpiresAtMs: '1' }),
            async () => new Response('not json', { status: 200 }),
            async () => Promise.reject(new TypeError('network')),
        ]) {
            await expect(outcome(response)).resolves.toEqual({ status: 'unavailable' });
        }
    });
});

describe('createBrowserSessionCoordinator', () => {
    it('refuses to run without Web Locks or BroadcastChannel instead of refreshing uncoordinated', () => {
        vi.stubGlobal('navigator', {});
        expect(() => createBrowserSessionCoordinator()).toThrow(/Web Locks/);

        vi.unstubAllGlobals();
        vi.stubGlobal('navigator', { locks: {} });
        vi.stubGlobal('BroadcastChannel', undefined);
        expect(() => createBrowserSessionCoordinator()).toThrow(/BroadcastChannel/);
    });
});

const refreshed = (token: AccessTokenState): RefreshOutcome => ({ status: 'refreshed', token });

const json = (status: number, body: unknown): Response =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

/** Two tabs of one origin: a shared lock manager and channel hub, one manual clock and one manual timer queue. */
const createWorld = () => {
    const clock = { now: 0 };
    const timers = createTimers();
    const hub = createChannelHub();
    const locks = createLockManager();

    return {
        clock,
        timers,
        hub,
        locks,
        settle: async () => {
            for (let index = 0; index < 50; index += 1) {
                await Promise.resolve();
            }
        },
        tab: (refresh: () => Promise<RefreshOutcome>) => {
            const refreshMock = vi.fn(refresh);

            return {
                refresh: refreshMock,
                coordinator: new SessionTokenCoordinator({
                    locks,
                    channel: hub.create(),
                    refresh: refreshMock,
                    now: () => clock.now,
                    setTimer: timers.set,
                }),
            };
        },
    };
};

const createTimers = () => {
    const queue = new Map<number, () => void>();
    let nextId = 0;

    return {
        set: (callback: () => void, _delayMs: number): (() => void) => {
            const id = nextId++;
            queue.set(id, callback);

            return () => {
                queue.delete(id);
            };
        },
        /** Fires every pending timer; the tests only use one delay. */
        advance: (_ms: number): void => {
            for (const [id, callback] of [...queue]) {
                queue.delete(id);
                callback();
            }
        },
        pending: (): number => queue.size,
    };
};

/** `BroadcastChannel` semantics: asynchronous delivery to every other channel, never to the sender. */
const createChannelHub = () => {
    const channels = new Set<ChannelLike>();

    return {
        create: (): ChannelLike => {
            const channel: ChannelLike = {
                onmessage: null,
                postMessage: message => {
                    for (const peer of channels) {
                        if (peer !== channel) {
                            queueMicrotask(() => peer.onmessage?.({ data: structuredClone(message) }));
                        }
                    }
                },
                close: () => {
                    channels.delete(channel);
                },
            };
            channels.add(channel);

            return channel;
        },
    };
};

/** Exclusive Web Locks: requests for one name run strictly one after another, in order. */
const createLockManager = (): LockManagerLike => {
    const tails = new Map<string, Promise<unknown>>();

    return {
        request: <T>(name: string, _options: { readonly mode: 'exclusive' }, callback: () => Promise<T>): Promise<T> => {
            const previous = tails.get(name) ?? Promise.resolve();
            const run = previous.then(callback, callback);
            tails.set(
                name,
                run.catch(() => undefined)
            );

            return run;
        },
    };
};
