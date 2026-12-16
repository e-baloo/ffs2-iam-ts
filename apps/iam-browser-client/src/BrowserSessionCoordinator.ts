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

import {
    SessionTokenCoordinator,
    type ChannelLike,
    type RefreshOutcome,
    type SessionTokenCoordinatorOptions,
} from './SessionTokenCoordinator';

const MAX_TOKEN_LENGTH = 16_384;

/**
 * Calls IAM's cookie-authenticated refresh. The browser adds the `Origin` header and the Strict refresh cookie;
 * the response carries the new access token (kept in memory) and, as `Set-Cookie`, the replacement credential.
 * `401` means IAM refused the credential; anything else, including a network error, is "unavailable".
 */
export const refreshViaIam = async (
    fetchFunction: typeof fetch,
    endpoint = '/auth/refresh'
): Promise<RefreshOutcome> => {
    let response: Response;

    try {
        response = await fetchFunction(endpoint, {
            method: 'POST',
            credentials: 'same-origin',
            cache: 'no-store',
            headers: { 'content-type': 'application/json' },
            body: '{}',
        });
    } catch {
        return { status: 'unavailable' };
    }

    if (response.status === 401) {
        return { status: 'denied' };
    }

    if (response.status !== 200) {
        return { status: 'unavailable' };
    }

    try {
        const body: unknown = await response.json();
        const record = body !== null && typeof body === 'object' ? (body as Record<string, unknown>) : {};

        return typeof record.accessToken === 'string' &&
            record.accessToken.length > 0 &&
            record.accessToken.length <= MAX_TOKEN_LENGTH &&
            Number.isSafeInteger(record.accessTokenExpiresAtMs)
            ? {
                  status: 'refreshed',
                  token: { accessToken: record.accessToken, expiresAtMs: record.accessTokenExpiresAtMs as number },
              }
            : { status: 'unavailable' };
    } catch {
        return { status: 'unavailable' };
    }
};

/** A `BroadcastChannel` never delivers a message to the object that posted it, only to its same-origin peers. */
const adaptBroadcastChannel = (channel: BroadcastChannel): ChannelLike => ({
    postMessage: message => channel.postMessage(message),
    set onmessage(handler: ChannelLike['onmessage']) {
        channel.onmessage = handler === null ? null : event => handler({ data: event.data });
    },
    get onmessage() {
        return null;
    },
    close: () => channel.close(),
});

/**
 * Wires the coordinator to the real browser. Cross-tab coordination is mandatory, so a browser without Web Locks
 * or BroadcastChannel is refused instead of silently falling back to uncoordinated refreshes that would replay a
 * consumed credential and revoke the session.
 */
export const createBrowserSessionCoordinator = (
    overrides: Partial<Pick<SessionTokenCoordinatorOptions, 'lockName' | 'freshnessMarginMs' | 'peerReplyTimeoutMs' | 'failureCooldownMs'>> & {
        readonly channelName?: string;
        readonly refreshEndpoint?: string;
    } = {}
): SessionTokenCoordinator => {
    const locks = typeof navigator === 'undefined' ? undefined : navigator.locks;

    if (locks === undefined || typeof BroadcastChannel === 'undefined') {
        throw new Error('Cross-tab refresh coordination requires Web Locks and BroadcastChannel.');
    }

    const { channelName, refreshEndpoint, ...tuning } = overrides;

    return new SessionTokenCoordinator({
        ...tuning,
        locks: locks as SessionTokenCoordinatorOptions['locks'],
        channel: adaptBroadcastChannel(new BroadcastChannel(channelName ?? 'ffs2-iam-session')),
        refresh: () => refreshViaIam(globalThis.fetch.bind(globalThis), refreshEndpoint),
        now: () => Date.now(),
        setTimer: (callback, delayMs) => {
            const handle = setTimeout(callback, delayMs);

            return () => clearTimeout(handle);
        },
    });
};
