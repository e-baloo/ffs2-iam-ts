/*
 * Local-only Keycloak passkey qualification helper.
 * It uses a public PKCE client, keeps tokens in memory, and never prints tokens,
 * authorization codes, nonces, or refresh tokens.
 */

import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import { createRemoteJWKSet, jwtVerify } from 'jose';

const DEFAULT_ISSUER = 'http://localhost:18080/realms/iam-passkey-test';
const CLIENT_ID = 'ffs2-iam-passkey-test';
const REDIRECT_URI = 'http://127.0.0.1:19090/callback';
const CALLBACK_HOST = '127.0.0.1';
const CALLBACK_PORT = 19090;
const CALLBACK_PATH = '/callback';
const PROOF_MARKER = 'urn:ffs2:iam:amr:webauthn-uv';
const PROOF_MAX_AGE_MS = 300_000;
const AUTH_TIME_PRECISION_MS = 1_000;
const MAX_RESPONSE_BYTES = 64 * 1024;
let failureStage = 'startup';
let failureDetail;

const options = parseOptions(process.argv.slice(2));
const issuer = process.env.KEYCLOAK_POC_ISSUER ?? DEFAULT_ISSUER;
const clockUncertaintyMs = readClockUncertainty();

try {
    await run();
} catch {
    const detail = failureDetail ? ` (${failureDetail})` : '';
    console.error(`The local Keycloak passkey check failed during ${failureStage}${detail}. No token or provider response was printed.`);
    process.exitCode = 1;
}

async function run() {
    failureStage = 'provider-discovery';
    const issuerUrl = validateIssuer(issuer);
    const metadata = await fetchJson(`${issuer}/.well-known/openid-configuration`);

    if (metadata.issuer !== issuer) {
        throw new Error('Issuer mismatch');
    }

    const authorizationEndpoint = validateProviderEndpoint(metadata.authorization_endpoint, issuerUrl);
    const tokenEndpoint = validateProviderEndpoint(metadata.token_endpoint, issuerUrl);
    const jwksUri = validateProviderEndpoint(metadata.jwks_uri, issuerUrl);
    const state = randomBytes(32).toString('base64url');
    const nonce = randomBytes(32).toString('base64url');
    const codeVerifier = randomBytes(32).toString('base64url');
    const codeChallenge = createHash('sha256').update(codeVerifier).digest('base64url');
    const server = createServer();

    const authorizationUrl = new URL(authorizationEndpoint);
    authorizationUrl.search = new URLSearchParams({
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        response_type: 'code',
        scope: 'openid',
        state,
        nonce,
        code_challenge: codeChallenge,
        code_challenge_method: 'S256',
        prompt: 'login',
        max_age: '0',
    }).toString();

    failureStage = 'callback-listener';
    await listen(server);
    console.info(`Open this local URL in the browser you want to test: http://${CALLBACK_HOST}:${CALLBACK_PORT}/start`);
    console.info(`Waiting up to ${options.timeoutSeconds} seconds for the loopback callback.`);

    try {
        failureStage = 'waiting-for-callback';
        const callback = await waitForCallback(server, state, options.timeoutSeconds, authorizationUrl, issuer);
        await close(server);

        if (callback.error || !callback.code) {
            throw new Error('Authorization was not completed');
        }

        if (options.exchangeDelaySeconds > 0) {
            failureStage = 'authorization-code-delay';
            console.info(`Holding the authorization code in memory; waiting ${options.exchangeDelaySeconds} seconds before code exchange.`);
            await new Promise((resolve) => setTimeout(resolve, options.exchangeDelaySeconds * 1_000));
        }

        failureStage = 'authorization-code-exchange';
        const tokens = await exchangeCode(tokenEndpoint, callback.code, codeVerifier);
        const keySet = createRemoteJWKSet(new URL(jwksUri), { timeoutDuration: 5_000 });
        failureStage = 'id-token-validation';
        const initial = await verifyIdToken(tokens.id_token, keySet, nonce);
        const initialReport = buildClaimReport(initial);
        const initialEvidenceCheck = initialReport.privateWebAuthnUvMarkerPresent && initialReport.proofFreshAtCapture;

        const report = {
            issuer,
            clientId: CLIENT_ID,
            signatureAndOidcChecks: 'passed (RS256, response issuer, ID-token issuer/audience/nonce, exp/iat)',
            initialIdToken: initialReport,
            evidenceClaimsPassAtCapture: initialEvidenceCheck,
        };

        if (options.refreshAfterSeconds !== undefined) {
            failureStage = 'refresh-check';
            report.refresh = await checkRefresh({
                delaySeconds: options.refreshAfterSeconds,
                refreshToken: tokens.refresh_token,
                tokenEndpoint,
                keySet,
                initialAuthTime: initial.auth_time,
            });
        } else if (options.refreshProbeStartSeconds !== undefined) {
            failureStage = 'refresh-probe-sequence';
            report.refreshProbes = await checkRefreshSequence({
                startSeconds: options.refreshProbeStartSeconds,
                count: options.refreshProbeCount,
                refreshToken: tokens.refresh_token,
                tokenEndpoint,
                keySet,
                initialAuthTime: initial.auth_time,
            });
        }

        failureStage = 'report';
        console.info(JSON.stringify(report, null, 2));

        if (
            !initialEvidenceCheck ||
            (options.refreshAfterSeconds !== undefined && report.refresh?.checksPassed !== true) ||
            (options.refreshProbeStartSeconds !== undefined && report.refreshProbes?.checksPassed !== true)
        ) {
            process.exitCode = 1;
        }
    } finally {
        await close(server);
    }
}

async function exchangeCode(tokenEndpoint, code, codeVerifier) {
    const response = await fetchJson(tokenEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
            grant_type: 'authorization_code',
            client_id: CLIENT_ID,
            code,
            redirect_uri: REDIRECT_URI,
            code_verifier: codeVerifier,
        }),
    });

    if (typeof response.id_token !== 'string' || response.id_token.length === 0) {
        throw new Error('Missing ID token');
    }

    return response;
}

async function verifyIdToken(idToken, keySet, expectedNonce) {
    let verified;
    try {
        verified = await jwtVerify(idToken, keySet, {
            issuer,
            audience: CLIENT_ID,
            algorithms: ['RS256'],
            requiredClaims: ['iss', 'sub', 'aud', 'exp', 'iat', 'auth_time'],
            maxTokenAge: 3_600,
            clockTolerance: 0,
        });
    } catch (error) {
        const code = typeof error?.code === 'string' && /^ERR_(JWT|JWS|JWKS)_[A-Z_]+$/.test(error.code)
            ? error.code
            : 'verification-error';
        const claim = ['iss', 'sub', 'aud', 'exp', 'iat', 'auth_time', 'nonce'].includes(error?.claim)
            ? ` claim=${error.claim}`
            : '';
        failureDetail = `${code}${claim}`;
        throw error;
    }

    const { payload, protectedHeader } = verified;
    if (protectedHeader.alg !== 'RS256') {
        failureDetail = 'unexpected-signing-algorithm';
        throw new Error('Invalid ID token evidence');
    }
    if (!Number.isSafeInteger(payload.auth_time) || !Number.isSafeInteger(payload.iat)) {
        failureDetail = 'invalid-auth-time-claims';
        throw new Error('Invalid ID token evidence');
    }
    if (payload.auth_time <= 0 || payload.auth_time > payload.iat) {
        failureDetail = 'invalid-auth-time-order';
        throw new Error('Invalid ID token evidence');
    }
    if (expectedNonce !== undefined && payload.nonce !== expectedNonce) {
        failureDetail = 'nonce-mismatch';
        throw new Error('Invalid ID token evidence');
    }

    return payload;
}

function buildClaimReport(claims) {
    const amr = Array.isArray(claims.amr) && claims.amr.every((value) => typeof value === 'string') ? claims.amr : [];
    const markerPresent = amr.includes(PROOF_MARKER);
    const rawAgeMs = Date.now() - claims.auth_time * 1_000;
    const worstCaseAgeMs = rawAgeMs + clockUncertaintyMs + AUTH_TIME_PRECISION_MS - 1;
    const proofFreshAtCapture =
        rawAgeMs >= -clockUncertaintyMs &&
        Number.isSafeInteger(worstCaseAgeMs) &&
        worstCaseAgeMs >= 0 &&
        worstCaseAgeMs < PROOF_MAX_AGE_MS;

    return {
        amr,
        privateWebAuthnUvMarkerPresent: markerPresent,
        auth_time: claims.auth_time,
        iat: claims.iat,
        exp: claims.exp,
        estimatedRawAgeMs: rawAgeMs,
        conservativeAgeMs: worstCaseAgeMs,
        clockUncertaintyMs,
        authTimeResolutionMs: AUTH_TIME_PRECISION_MS,
        proofFreshAtCapture,
    };
}

async function checkRefresh({ delaySeconds, refreshToken, tokenEndpoint, keySet, initialAuthTime }) {
    if (typeof refreshToken !== 'string' || refreshToken.length === 0) {
        return {
            available: false,
            checksPassed: false,
            reason: 'Keycloak did not return a regular refresh token.',
        };
    }

    console.info(`Holding the refresh token in memory; waiting ${delaySeconds} seconds before the refresh check.`);
    await new Promise((resolve) => setTimeout(resolve, delaySeconds * 1_000));

    const probe = await requestRefreshProbe({
        refreshToken,
        tokenEndpoint,
        keySet,
        initialAuthTime,
    });

    const { nextRefreshToken: _nextRefreshToken, ...reportedProbe } = probe;
    return { ...reportedProbe, delaySeconds };
}

async function checkRefreshSequence({ startSeconds, count, refreshToken, tokenEndpoint, keySet, initialAuthTime }) {
    if (typeof refreshToken !== 'string' || refreshToken.length === 0) {
        return {
            available: false,
            checksPassed: false,
            probes: [],
            reason: 'Keycloak did not return a regular refresh token.',
        };
    }

    const probes = [];
    let activeRefreshToken = refreshToken;
    let previousProbeSecond = 0;

    for (let index = 0; index < count; index += 1) {
        const probeSecond = startSeconds + index;
        const waitSeconds = probeSecond - previousProbeSecond;
        console.info(`Holding the refresh token in memory; waiting ${waitSeconds} seconds for probe ${probeSecond}.`);
        await new Promise(resolve => setTimeout(resolve, waitSeconds * 1_000));

        const probe = await requestRefreshProbe({
            refreshToken: activeRefreshToken,
            tokenEndpoint,
            keySet,
            initialAuthTime,
        });

        if (!probe.available) {
            return {
                available: false,
                checksPassed: false,
                probes,
                reason: probe.reason,
            };
        }

        activeRefreshToken = probe.nextRefreshToken ?? activeRefreshToken;
        previousProbeSecond = probeSecond;
        const { nextRefreshToken: _nextRefreshToken, ...reportedProbe } = probe;
        probes.push({
            secondsAfterCodeExchange: probeSecond,
            ...reportedProbe,
        });
    }

    return {
        available: true,
        probes,
        checksPassed: probes.every(probe => probe.checksPassed),
    };
}

async function requestRefreshProbe({ refreshToken, tokenEndpoint, keySet, initialAuthTime }) {
    const refreshed = await fetchJson(tokenEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
            grant_type: 'refresh_token',
            client_id: CLIENT_ID,
            refresh_token: refreshToken,
        }),
    });

    if (typeof refreshed.id_token !== 'string' || refreshed.id_token.length === 0) {
        return {
            available: false,
            checksPassed: false,
            reason: 'The refresh response did not contain an ID token to inspect.',
        };
    }

    const claims = await verifyIdToken(refreshed.id_token, keySet);
    const claimReport = buildClaimReport(claims);
    const authTimeUnchanged = claims.auth_time === initialAuthTime;
    const markerMatchesConservativeFreshness =
        claimReport.privateWebAuthnUvMarkerPresent === claimReport.proofFreshAtCapture;

    return {
        available: true,
        idToken: claimReport,
        authTimeUnchanged,
        markerMatchesConservativeFreshness,
        checksPassed: authTimeUnchanged && markerMatchesConservativeFreshness,
        ...(typeof refreshed.refresh_token === 'string' && refreshed.refresh_token.length > 0
            ? { nextRefreshToken: refreshed.refresh_token }
            : {}),
    };
}

async function waitForCallback(server, expectedState, timeoutSeconds, authorizationUrl, expectedIssuer) {
    return new Promise((resolve, reject) => {
        const timeout = setTimeout(() => reject(new Error('Callback timed out')), timeoutSeconds * 1_000);
        let authorizationStartIssued = false;

        server.on('request', (request, response) => {
            const callbackUrl = new URL(request.url ?? '/', REDIRECT_URI);

            if (request.method !== 'GET' || callbackUrl.pathname !== CALLBACK_PATH) {
                if (request.method === 'GET' && callbackUrl.pathname === '/start') {
                    if (authorizationStartIssued) {
                        response.writeHead(409, {
                            'cache-control': 'no-store',
                            'content-type': 'text/plain; charset=utf-8',
                            'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
                            'referrer-policy': 'no-referrer',
                            'x-content-type-options': 'nosniff',
                        }).end('This authorization flow has already started. Do not retry it in another tab; stop this test run.');
                        return;
                    }

                    authorizationStartIssued = true;
                    response.writeHead(302, {
                        'cache-control': 'no-store',
                        'location': authorizationUrl.toString(),
                        'referrer-policy': 'no-referrer',
                    }).end();
                    return;
                }

                response.writeHead(404, { 'cache-control': 'no-store' }).end('Not found.');
                return;
            }

            const returnedState = callbackUrl.searchParams.get('state') ?? '';

            if (!safeEqual(returnedState, expectedState)) {
                response.writeHead(400, { 'cache-control': 'no-store' }).end('Invalid state.');
                return;
            }

            if (callbackUrl.searchParams.get('iss') !== expectedIssuer) {
                response.writeHead(400, { 'cache-control': 'no-store' }).end('Invalid issuer.');
                return;
            }

            clearTimeout(timeout);
            response.writeHead(200, {
                'cache-control': 'no-store',
                'content-type': 'text/plain; charset=utf-8',
                'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
                'referrer-policy': 'no-referrer',
                'x-content-type-options': 'nosniff',
            }).end('OIDC response received. You may close this tab.');

            resolve({
                code: callbackUrl.searchParams.get('code'),
                error: callbackUrl.searchParams.get('error'),
            });
        });

        server.once('error', () => {
            clearTimeout(timeout);
            reject(new Error('Callback server failed'));
        });
    });
}

function safeEqual(left, right) {
    const leftBytes = Buffer.from(left);
    const rightBytes = Buffer.from(right);
    return leftBytes.length === rightBytes.length && timingSafeEqual(leftBytes, rightBytes);
}

async function fetchJson(url, init = {}) {
    const response = await fetch(url, {
        ...init,
        headers: { accept: 'application/json', ...init.headers },
        redirect: 'error',
        signal: AbortSignal.timeout(10_000),
        cache: 'no-store',
    });

    if (!response.ok || !response.headers.get('content-type')?.toLowerCase().includes('application/json')) {
        throw new Error('Unexpected provider response');
    }

    const declaredLength = Number(response.headers.get('content-length') ?? 0);

    if (Number.isFinite(declaredLength) && declaredLength > MAX_RESPONSE_BYTES) {
        throw new Error('Provider response too large');
    }

    const chunks = [];
    let totalBytes = 0;

    for await (const chunk of response.body) {
        totalBytes += chunk.length;

        if (totalBytes > MAX_RESPONSE_BYTES) {
            throw new Error('Provider response too large');
        }

        chunks.push(chunk);
    }

    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

function validateIssuer(value) {
    const url = new URL(value);

    if (
        url.protocol !== 'http:' ||
        !['localhost', '127.0.0.1'].includes(url.hostname) ||
        url.username ||
        url.password ||
        url.search ||
        url.hash ||
        !url.pathname.startsWith('/realms/') ||
        value !== url.toString().replace(/\/$/, '')
    ) {
        throw new Error('Only the canonical loopback HTTP POC issuer is allowed');
    }

    return url;
}

function validateProviderEndpoint(value, issuerUrl) {
    const url = new URL(value);

    if (
        url.origin !== issuerUrl.origin ||
        url.protocol !== 'http:' ||
        !['localhost', '127.0.0.1'].includes(url.hostname) ||
        url.username ||
        url.password ||
        url.hash
    ) {
        throw new Error('Provider endpoint is outside the configured loopback origin');
    }

    return url;
}

function parseOptions(args) {
    const parsed = {
        timeoutSeconds: 180,
        refreshAfterSeconds: undefined,
        refreshProbeStartSeconds: undefined,
        refreshProbeCount: undefined,
        exchangeDelaySeconds: 0,
    };

    for (const arg of args) {
        const match = /^--(timeout-seconds|refresh-after-seconds|refresh-probe-start-seconds|refresh-probe-count|exchange-delay-seconds)=(\d+)$/.exec(arg);

        if (!match) {
            throw new Error('Invalid command-line option');
        }

        const value = Number(match[2]);

        if (!Number.isSafeInteger(value)) {
            throw new Error('Invalid command-line option');
        }

        if (match[1] === 'timeout-seconds' && value >= 30 && value <= 900) {
            parsed.timeoutSeconds = value;
        } else if (match[1] === 'refresh-after-seconds' && value >= 0 && value <= 1_800) {
            parsed.refreshAfterSeconds = value;
        } else if (match[1] === 'refresh-probe-start-seconds' && value >= 0 && value <= 1_800) {
            parsed.refreshProbeStartSeconds = value;
        } else if (match[1] === 'refresh-probe-count' && value >= 2 && value <= 10) {
            parsed.refreshProbeCount = value;
        } else if (match[1] === 'exchange-delay-seconds' && value >= 0 && value <= 30) {
            parsed.exchangeDelaySeconds = value;
        } else {
            throw new Error('Invalid command-line option range');
        }
    }

    if (
        (parsed.refreshProbeStartSeconds === undefined) !== (parsed.refreshProbeCount === undefined) ||
        (parsed.refreshProbeStartSeconds !== undefined && parsed.refreshAfterSeconds !== undefined) ||
        (parsed.refreshProbeStartSeconds !== undefined &&
            parsed.refreshProbeStartSeconds + parsed.refreshProbeCount - 1 > 1_800)
    ) {
        throw new Error('Refresh probe sequence options are incomplete or incompatible.');
    }

    return parsed;
}

function readClockUncertainty() {
    const raw = process.env.KEYCLOAK_POC_CLOCK_UNCERTAINTY_MS ?? '1000';

    if (!/^\d+$/.test(raw) || !Number.isSafeInteger(Number(raw)) || Number(raw) > 60_000) {
        throw new Error('Invalid clock uncertainty');
    }

    return Number(raw);
}

function listen(server) {
    return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(CALLBACK_PORT, CALLBACK_HOST, () => {
            server.removeListener('error', reject);
            resolve();
        });
    });
}

function close(server) {
    return new Promise((resolve) => {
        if (!server.listening) {
            resolve();
            return;
        }

        server.close(() => resolve());
    });
}
