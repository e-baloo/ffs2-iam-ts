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

import { z } from 'zod';
import type {
    ProviderAccountStatus,
    ProviderAccountStatusReaderPort,
} from '../../../application/ports/ProviderAccountStatusReaderPort';
import { areTrustedCanonicalProviderUrls } from '../config/KeycloakMachineClientCredentialsConfiguration';
import type { KeycloakAccountStatusSyncConfiguration } from '../config/KeycloakAccountStatusSyncConfiguration';

const REQUEST_TIMEOUT_MS = 5_000;
const MAX_RESPONSE_BYTES = 64 * 1_024;
const MAX_ADMIN_TOKEN_LIFETIME_SECONDS = 300;
const TOKEN_REFRESH_MARGIN_MS = 30_000;
const SUBJECT_PATTERN = /^[A-Za-z0-9._~-]{1,128}$/;

const TokenResponseSchema = z.object({
    access_token: z.string().min(1).max(32_768),
    token_type: z.string().min(1).max(32),
    expires_in: z.number().int().positive().safe(),
});

const UserRepresentationSchema = z.object({ id: z.string().min(1).max(128), enabled: z.boolean() });

/**
 * Reads one human account's `enabled` flag through the Keycloak Admin REST API with a dedicated read-only
 * client (`client_credentials`, realm-management `view-users` only; on Keycloak 26.8 the client must also carry the
 * `kc-admin-api` default client scope, which adds the Admin API audience, or every read is a 401). Every failure that is not an authoritative
 * answer about that exact subject is `unavailable` (or `not-found` for a 404), never `disabled`. The admin
 * token is an in-memory, single-flight cache; it is never logged, persisted, or returned.
 */
export class KeycloakAccountStatusReaderAdapter implements ProviderAccountStatusReaderPort {
    readonly issuer: string;
    private cachedToken: Readonly<{ value: string; expiresAtMs: number }> | undefined;
    private pendingToken: Promise<string | undefined> | undefined;

    constructor(
        private readonly configuration: KeycloakAccountStatusSyncConfiguration,
        private readonly fetcher: typeof fetch = fetch,
        private readonly nowMs: () => number = Date.now
    ) {
        if (
            !areTrustedCanonicalProviderUrls(
                configuration.issuer,
                configuration.tokenEndpoint,
                configuration.adminUsersEndpoint,
                configuration.allowInsecureLocalhost
            )
        ) {
            throw new Error('Keycloak account status provider URLs must be trusted canonical URLs.');
        }

        this.issuer = configuration.issuer;
    }

    async readAccountStatus(subject: string): Promise<ProviderAccountStatus> {
        if (typeof subject !== 'string' || !SUBJECT_PATTERN.test(subject)) {
            return 'unavailable';
        }

        try {
            const token = await this.readAdminToken();

            if (token === undefined) {
                return 'unavailable';
            }

            const response = await this.fetcher(
                new Request(`${this.configuration.adminUsersEndpoint}/${encodeURIComponent(subject)}`, {
                    method: 'GET',
                    headers: { accept: 'application/json', authorization: `Bearer ${token}`, 'cache-control': 'no-store' },
                    redirect: 'error',
                    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
                })
            );

            if (response.status === 404) {
                await response.body?.cancel().catch(() => undefined);

                return 'not-found';
            }

            if (response.status === 401) {
                this.cachedToken = undefined;
            }

            if (response.status !== 200 || !isJsonContentType(response.headers.get('content-type'))) {
                await response.body?.cancel().catch(() => undefined);

                return 'unavailable';
            }

            const representation = UserRepresentationSchema.safeParse(
                JSON.parse(await readBoundedText(response, MAX_RESPONSE_BYTES)) as unknown
            );

            if (!representation.success || representation.data.id !== subject) {
                return 'unavailable';
            }

            return representation.data.enabled ? 'enabled' : 'disabled';
        } catch {
            return 'unavailable';
        }
    }

    private readAdminToken(): Promise<string | undefined> {
        if (this.cachedToken !== undefined && this.cachedToken.expiresAtMs - TOKEN_REFRESH_MARGIN_MS > this.nowMs()) {
            return Promise.resolve(this.cachedToken.value);
        }

        this.pendingToken ??= this.requestAdminToken().finally(() => {
            this.pendingToken = undefined;
        });

        return this.pendingToken;
    }

    private async requestAdminToken(): Promise<string | undefined> {
        const response = await this.fetcher(
            new Request(this.configuration.tokenEndpoint, {
                method: 'POST',
                headers: {
                    accept: 'application/json',
                    'cache-control': 'no-store',
                    'content-type': 'application/x-www-form-urlencoded',
                },
                body: new URLSearchParams({
                    grant_type: 'client_credentials',
                    client_id: this.configuration.clientId,
                    client_secret: this.configuration.clientSecret,
                }),
                redirect: 'error',
                signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
            })
        );

        if (!response.ok || !isJsonContentType(response.headers.get('content-type'))) {
            await response.body?.cancel().catch(() => undefined);

            return undefined;
        }

        const token = TokenResponseSchema.safeParse(JSON.parse(await readBoundedText(response, MAX_RESPONSE_BYTES)) as unknown);

        if (!token.success || token.data.token_type.toLowerCase() !== 'bearer') {
            return undefined;
        }

        const lifetimeMs = Math.min(token.data.expires_in, MAX_ADMIN_TOKEN_LIFETIME_SECONDS) * 1_000;

        this.cachedToken = Object.freeze({ value: token.data.access_token, expiresAtMs: this.nowMs() + lifetimeMs });

        return token.data.access_token;
    }
}

const isJsonContentType = (value: string | null): boolean =>
    value?.split(';', 1)[0]?.trim().toLowerCase() === 'application/json';

const readBoundedText = async (response: Response, maxBytes: number): Promise<string> => {
    if (response.body === null) {
        throw new TypeError('Provider response body is empty.');
    }

    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    try {
        while (true) {
            const { done, value } = await reader.read();

            if (done) {
                break;
            }

            totalBytes += value.byteLength;

            if (totalBytes > maxBytes) {
                await reader.cancel();
                throw new RangeError('Provider response is too large.');
            }

            chunks.push(value);
        }
    } finally {
        reader.releaseLock();
    }

    return Buffer.concat(chunks).toString('utf8');
};
