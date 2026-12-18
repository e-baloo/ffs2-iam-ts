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

import type { ClockPort } from '../../../application/ports/ClockPort';
import { OPAQUE_VALUE_PATTERN } from '../../../contracts/http/CommonHttpContract';
import type { HumanHttpConfiguration } from '../../outbound/config/HumanHttpConfiguration';

export { OPAQUE_VALUE_PATTERN };

export const LOGIN_BINDING_COOKIE_PREFIX = '__Host-iam_login_';
export const SELECTION_TICKET_COOKIE = '__Host-iam_selection_ticket';
export const SELECTION_BINDING_COOKIE = '__Host-iam_selection_binding';
export const REFRESH_COOKIE = '__Host-iam_refresh';
export const OPERATOR_REFRESH_COOKIE = '__Host-iam_operator_refresh';
/** `Retry-After` of a sign-in callback that failed only because the OIDC provider was unavailable. */
export const PROVIDER_RETRY_AFTER_SECONDS = '30';

const LOGIN_BINDING_MAX_AGE_SECONDS = 300;

export type HttpRequest = {
    readonly query: unknown;
    readonly body?: unknown;
    readonly headers: {
        readonly cookie?: string | string[];
        readonly origin?: string | string[];
        readonly authorization?: string | string[];
        readonly 'content-type'?: string | string[];
    };
};

export type HttpReply = {
    code(statusCode: number): HttpReply;
    header(name: string, value: string | readonly string[]): HttpReply;
    type(contentType: string): HttpReply;
    send(payload?: unknown): HttpReply;
};

export type CookieSameSite = 'Strict' | 'Lax';

/**
 * All cookies are `__Host-` prefixed (Secure, Path=/, no Domain), HttpOnly, and carry no readable credential.
 * The login binding must be Lax to survive the cross-site return from Keycloak; every other cookie is Strict.
 */
export const buildCookie = (name: string, value: string, maxAgeSeconds: number, sameSite: CookieSameSite): string =>
    `${name}=${value}; Path=/; Max-Age=${maxAgeSeconds}; HttpOnly; Secure; SameSite=${sameSite}`;

export const buildExpiredCookie = (name: string, sameSite: CookieSameSite): string => buildCookie(name, '', 0, sameSite);

export const loginBindingCookieName = (state: string): string => `${LOGIN_BINDING_COOKIE_PREFIX}${state}`;

export const buildLoginBindingCookie = (state: string, token: string): string =>
    buildCookie(loginBindingCookieName(state), token, LOGIN_BINDING_MAX_AGE_SECONDS, 'Lax');

export const buildExpiredLoginBindingCookie = (state: string): string =>
    buildExpiredCookie(loginBindingCookieName(state), 'Lax');

export const buildExpiredSelectionCookies = (): readonly string[] => [
    buildExpiredCookie(SELECTION_TICKET_COOKIE, 'Strict'),
    buildExpiredCookie(SELECTION_BINDING_COOKIE, 'Strict'),
];

/** Whole seconds until `expiresAtMs`, at least 1 and at most `capSeconds`; `undefined` when already expired. */
export const cookieLifetimeSeconds = (expiresAtMs: number, clock: ClockPort, capSeconds: number): number | undefined => {
    const remainingMs = expiresAtMs - clock.now() * 1_000;

    return Number.isFinite(remainingMs) && remainingMs > 0
        ? Math.min(capSeconds, Math.max(1, Math.ceil(remainingMs / 1_000)))
        : undefined;
};

export const setNoStoreHeaders = (reply: HttpReply): void => {
    reply
        .header('Cache-Control', 'no-store, max-age=0')
        .header('Pragma', 'no-cache')
        .header('Referrer-Policy', 'no-referrer')
        .header('X-Content-Type-Options', 'nosniff');
};

export const sendText = (reply: HttpReply, statusCode: number, body: string): HttpReply =>
    reply.code(statusCode).type('text/plain; charset=utf-8').send(body);

export const sendJson = (reply: HttpReply, statusCode: number, body: unknown): HttpReply =>
    reply.code(statusCode).type('application/json; charset=utf-8').send(body);

export const redirectToApplicationPath = (
    reply: HttpReply,
    configuration: HumanHttpConfiguration,
    path: string
): HttpReply => reply.code(302).header('Location', `${configuration.publicOrigin}${path}`).send();

export const readQuery = (value: unknown): Record<string, unknown> | undefined =>
    value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;

export const readSingleString = (value: unknown): string | undefined =>
    typeof value === 'string' && value.length > 0 ? value : undefined;

export const hasInvalidScalarParameter = (query: Record<string, unknown> | undefined, key: string): boolean =>
    query !== undefined && key in query && readSingleString(query[key]) === undefined;

/** Returns the value only when exactly one cookie has this name and the value has the opaque shape. */
export const readSingleOpaqueCookie = (
    cookieHeader: string | string[] | undefined,
    targetName: string
): string | undefined => {
    if (typeof cookieHeader !== 'string') {
        return undefined;
    }

    const matches = cookieHeader
        .split(';')
        .map(part => part.trim())
        .filter(part => part.slice(0, part.indexOf('=')) === targetName);

    if (matches.length !== 1) {
        return undefined;
    }

    const value = matches[0]?.slice(targetName.length + 1);

    return value !== undefined && OPAQUE_VALUE_PATTERN.test(value) ? value : undefined;
};

/** CSRF gate for cookie-authenticated mutations: exactly one `Origin`, equal to the one configured origin. */
export const hasAllowedOrigin = (request: HttpRequest, configuration: HumanHttpConfiguration): boolean =>
    typeof request.headers.origin === 'string' && request.headers.origin === configuration.publicOrigin;

export const hasJsonContentType = (request: HttpRequest): boolean => {
    const contentType = request.headers['content-type'];

    return typeof contentType === 'string' && /^application\/json\s*(?:;.*)?$/i.test(contentType);
};

export const UNAVAILABLE_BODY = Object.freeze({ error: 'unavailable' });

/** One answer for "missing", "malformed id" and "belongs to someone else", so existence is never revealed. */
export const NOT_FOUND_BODY = Object.freeze({ error: 'not-found' });

/** Shape of an internal User id in a path; anything else cannot name a User and is a `404`. */
export { USER_ID_PATTERN } from '../../../contracts/http/CommonHttpContract';

export const isPlainObject = (value: unknown): value is Record<string, unknown> =>
    value !== null && typeof value === 'object' && !Array.isArray(value);

export const isEmptyObject = (value: unknown): boolean => isPlainObject(value) && Object.keys(value).length === 0;

/**
 * Gate for every state-changing browser route: the configured transport, then the exact Origin, then the media
 * type — all before a credential is read or a service is called. Returns the sent reply when the request is refused.
 */
export const rejectUnsafeMutation = (
    request: HttpRequest,
    reply: HttpReply,
    configuration: HumanHttpConfiguration | null
): HttpReply | undefined => {
    if (configuration === null) {
        return sendJson(reply, 503, UNAVAILABLE_BODY);
    }

    if (!hasAllowedOrigin(request, configuration)) {
        return sendJson(reply, 403, { error: 'origin-not-allowed' });
    }

    return hasJsonContentType(request) ? undefined : sendJson(reply, 415, { error: 'unsupported-media-type' });
};

const MAX_BEARER_TOKEN_LENGTH = 16_384;
const BEARER_PATTERN = /^Bearer ([A-Za-z0-9\-._~+/]+=*)$/;

/** The single `Authorization: Bearer <token68>` credential, or undefined when absent, repeated or malformed. */
export const readBearerToken = (request: HttpRequest): string | undefined => {
    const header = request.headers.authorization;

    if (typeof header !== 'string') {
        return undefined;
    }

    const token = BEARER_PATTERN.exec(header)?.[1];

    return token !== undefined && token.length <= MAX_BEARER_TOKEN_LENGTH ? token : undefined;
};

/** `401` with the Bearer challenge; the reason is deliberately not revealed. */
export const sendUnauthenticated = (reply: HttpReply): HttpReply => {
    reply.header('WWW-Authenticate', 'Bearer');

    return sendJson(reply, 401, { error: 'unauthenticated' });
};

const PAGE_NUMBER_PATTERN = /^[1-9][0-9]{0,8}$/;

/**
 * ADR-029 query parameters of a collection route: only `page` and `pageSize`, each a plain decimal integer,
 * `pageSize` within 10–100. Anything else is `undefined` (reject, never clamp); absent parameters stay absent.
 */
export const readNumberedPageQuery = (query: unknown): Readonly<{ page?: number; pageSize?: number }> | undefined => {
    const parameters = readQuery(query) ?? {};

    if (Object.keys(parameters).some(key => key !== 'page' && key !== 'pageSize')) {
        return undefined;
    }

    const page = readPageInteger(parameters.page, 1, 1_000_000);
    const pageSize = readPageInteger(parameters.pageSize, 10, 100);

    return page === null || pageSize === null
        ? undefined
        : Object.freeze({
              ...(page === undefined ? {} : { page }),
              ...(pageSize === undefined ? {} : { pageSize }),
          });
};

/** `undefined` when absent, `null` when present but not an integer within `min..max`. */
const readPageInteger = (value: unknown, min: number, max: number): number | undefined | null => {
    if (value === undefined) {
        return undefined;
    }

    if (typeof value !== 'string' || !PAGE_NUMBER_PATTERN.test(value)) {
        return null;
    }

    const parsed = Number(value);

    return parsed >= min && parsed <= max ? parsed : null;
};

/** `active` or `suspended` for exactly `{status}`; `undefined` for any other body (reject, never coerce). */
export const readStatusBody = (body: unknown): 'active' | 'suspended' | undefined =>
    isPlainObject(body) && Object.keys(body).length === 1 && (body.status === 'active' || body.status === 'suspended')
        ? body.status
        : undefined;
