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
import type { KeycloakAccountStatusSyncConfiguration } from '../config/KeycloakAccountStatusSyncConfiguration';
import { KeycloakAccountStatusReaderAdapter } from './KeycloakAccountStatusReaderAdapter';

const SUBJECT = '0b7f6a52-3a54-4f3e-9d52-4a3b9f1c2d10';
const CONFIGURATION: KeycloakAccountStatusSyncConfiguration = Object.freeze({
    issuer: 'https://idp.example/realms/ffs2',
    tokenEndpoint: 'https://idp.example/realms/ffs2/protocol/openid-connect/token',
    adminUsersEndpoint: 'https://idp.example/admin/realms/ffs2/users',
    clientId: 'iam-status-reader',
    clientSecret: 'not-a-real-secret',
    allowInsecureLocalhost: false,
    intervalSeconds: 60,
    maxSuspensionsPerCycle: 20,
});

const json = (body: unknown, status = 200, contentType = 'application/json') =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': contentType } });
const token = (expiresIn = 60) => json({ access_token: 'admin-token', token_type: 'Bearer', expires_in: expiresIn });

type Call = { url: string; method: string; authorization: string | null; body: string };

const harness = (responder: (call: Call, index: number) => Response | Promise<Response>) => {
    const calls: Call[] = [];
    let nowMs = 1_000_000;
    const fetcher = (async (input: Request) => {
        const call: Call = {
            url: input.url,
            method: input.method,
            authorization: input.headers.get('authorization'),
            body: await input.text(),
        };
        calls.push(call);

        return responder(call, calls.length - 1);
    }) as unknown as typeof fetch;

    return {
        calls,
        advance: (ms: number) => {
            nowMs += ms;
        },
        reader: new KeycloakAccountStatusReaderAdapter(CONFIGURATION, fetcher, () => nowMs),
    };
};

const standard = (representation: Response | (() => Response)) =>
    harness(call => (call.url === CONFIGURATION.tokenEndpoint ? token() : typeof representation === 'function' ? representation() : representation));

describe('KeycloakAccountStatusReaderAdapter', () => {
    it('reads enabled and disabled from the exact subject, authenticating with the cached client token', async () => {
        const h = standard(() => json({ id: SUBJECT, enabled: true, username: 'ignored' }));

        expect(await h.reader.readAccountStatus(SUBJECT)).toBe('enabled');
        expect(h.calls[0]).toMatchObject({ url: CONFIGURATION.tokenEndpoint, method: 'POST' });
        expect(new URLSearchParams(h.calls[0]?.body).get('grant_type')).toBe('client_credentials');
        expect(h.calls[1]).toMatchObject({
            url: `${CONFIGURATION.adminUsersEndpoint}/${SUBJECT}`,
            method: 'GET',
            authorization: 'Bearer admin-token',
        });

        expect(await h.reader.readAccountStatus(SUBJECT)).toBe('enabled');
        expect(h.calls.filter(c => c.url === CONFIGURATION.tokenEndpoint)).toHaveLength(1); // token reused
        expect(h.reader.issuer).toBe(CONFIGURATION.issuer);
    });

    it('answers disabled only for an explicit enabled:false on the same subject', async () => {
        expect(await standard(() => json({ id: SUBJECT, enabled: false })).reader.readAccountStatus(SUBJECT)).toBe('disabled');
        expect(await standard(() => json({ id: 'someone-else', enabled: false })).reader.readAccountStatus(SUBJECT)).toBe('unavailable');
        expect(await standard(() => json({ id: SUBJECT })).reader.readAccountStatus(SUBJECT)).toBe('unavailable');
        expect(await standard(() => json({ id: SUBJECT, enabled: 'false' })).reader.readAccountStatus(SUBJECT)).toBe('unavailable');
    });

    it('maps 404 to not-found and every other failure to unavailable, never disabled', async () => {
        expect(await standard(() => json({}, 404)).reader.readAccountStatus(SUBJECT)).toBe('not-found');

        for (const status of [400, 401, 403, 429, 500, 503]) {
            expect(await standard(() => json({ id: SUBJECT, enabled: false }, status)).reader.readAccountStatus(SUBJECT)).toBe('unavailable');
        }

        expect(await standard(() => json({ id: SUBJECT, enabled: false }, 200, 'text/html')).reader.readAccountStatus(SUBJECT)).toBe('unavailable');
        expect(await standard(() => new Response('not json', { status: 200, headers: { 'content-type': 'application/json' } })).reader.readAccountStatus(SUBJECT)).toBe('unavailable');
        expect(await standard(() => new Response('x'.repeat(70_000), { status: 200, headers: { 'content-type': 'application/json' } })).reader.readAccountStatus(SUBJECT)).toBe('unavailable');
        expect(await harness(() => Promise.reject(new Error('network down'))).reader.readAccountStatus(SUBJECT)).toBe('unavailable');
    });

    it('is unavailable when the reader cannot authenticate, and never calls the Admin API then', async () => {
        const h = harness(() => json({ error: 'unauthorized_client' }, 401));

        expect(await h.reader.readAccountStatus(SUBJECT)).toBe('unavailable');
        expect(h.calls).toHaveLength(1);

        expect(await harness(() => json({ access_token: 'x', token_type: 'mac', expires_in: 60 })).reader.readAccountStatus(SUBJECT)).toBe('unavailable');
    });

    it('drops the cached token after a 401 and when it nears expiry', async () => {
        let representation = 401;
        const h = harness(call =>
            call.url === CONFIGURATION.tokenEndpoint ? token(60) : json({ id: SUBJECT, enabled: true }, representation)
        );

        expect(await h.reader.readAccountStatus(SUBJECT)).toBe('unavailable');
        representation = 200;
        expect(await h.reader.readAccountStatus(SUBJECT)).toBe('enabled');
        expect(h.calls.filter(c => c.url === CONFIGURATION.tokenEndpoint)).toHaveLength(2);

        h.advance(31_000); // 60 s lifetime minus the 30 s refresh margin
        await h.reader.readAccountStatus(SUBJECT);
        expect(h.calls.filter(c => c.url === CONFIGURATION.tokenEndpoint)).toHaveLength(3);
    });

    it('shares one in-flight token request between concurrent reads', async () => {
        const h = standard(() => json({ id: SUBJECT, enabled: true }));

        await Promise.all([h.reader.readAccountStatus(SUBJECT), h.reader.readAccountStatus(SUBJECT), h.reader.readAccountStatus(SUBJECT)]);
        expect(h.calls.filter(c => c.url === CONFIGURATION.tokenEndpoint)).toHaveLength(1);
    });

    it('rejects a subject that is not a safe single path segment without any request', async () => {
        const h = standard(() => json({ id: SUBJECT, enabled: false }));

        for (const subject of ['', '../admin', 'a/b', 'a?x=1', 'a b', 'x'.repeat(129)]) {
            expect(await h.reader.readAccountStatus(subject)).toBe('unavailable');
        }

        expect(h.calls).toHaveLength(0);
    });

    it('refuses untrusted provider URLs at construction', () => {
        expect(
            () => new KeycloakAccountStatusReaderAdapter({ ...CONFIGURATION, adminUsersEndpoint: 'http://idp.example/admin/realms/ffs2/users' })
        ).toThrow('trusted canonical URLs');
    });
});
