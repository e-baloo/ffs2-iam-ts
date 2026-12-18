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

import { generateKeyPairSync } from 'node:crypto';
import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { join, resolve } from 'node:path';
import { ChannelCredentials } from '@grpc/grpc-js';
import { createSelfSignedTestCertificate } from '../../adapters/inbound/grpc/GrpcTestCertificates';
import { loadIamAuthorizationClient } from '../../adapters/inbound/grpc/IamAuthorizationProto';
import { NodeRefreshCredentialAdapter } from '../../adapters/outbound/crypto/NodeRefreshCredentialAdapter';
import { CatalogCustomerSessionAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogCustomerSessionAuditEventFactoryAdapter';
import { CreateCustomerSessionService } from '../../application/sessions/CreateCustomerSessionService';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { CUSTOMER_IAM_ADMIN_PERMISSION_IDS } from '../../domain/authorization/IamAdministrativePermissions';
import { parseCustomerId } from '../../domain/identifiers';
import { loadDirectory, seed, withLoadDatabase, type LoadDatabase } from './LoadFixtures';
import { check, measureConcurrent, type LoadResult } from './LoadMeasurement';
import { CONNECTION_ID, ISSUER, seedUsersAndCustomer, uuids, type ScenarioReport } from './LoadScenarios';

/** How much work the HTTP and gRPC series do; `smoke` proves the harness is correct, `full` is the measurement. */
export type HttpLoadScale = Readonly<{
    /** One session per in-flight request: it must be at least the highest concurrency. */
    sessions: number;
    concurrencies: readonly number[];
    requestsPerSeries: number;
    grpcHandshakes: number;
}>;

export const HTTP_SMOKE_SCALE: HttpLoadScale = Object.freeze({ sessions: 4, concurrencies: [1, 4], requestsPerSeries: 8, grpcHandshakes: 3 });
export const HTTP_FULL_SCALE: HttpLoadScale = Object.freeze({ sessions: 32, concurrencies: [1, 8, 32], requestsPerSeries: 1_000, grpcHandshakes: 100 });

const DIST = resolve(import.meta.dirname, '../../../dist');
// An HTTPS origin, as in production (a plain-HTTP origin is refused there); the load client simply sends it as Origin.
const ORIGIN = 'https://iam.load.test';
const REFRESH_COOKIE = '__Host-iam_refresh';
const ALPHA = parseCustomerId('1000000001');
const STARTUP_TIMEOUT_MS = 30_000;

/** The bundles the scenario starts as separate processes (ADR-101); `pnpm qualify:load` builds them first. */
export const httpLoadBundlesExist = (): boolean =>
    ['main-migrate.js', 'main-api.js', 'main-grpc.js'].every(name => existsSync(join(DIST, name)));

/**
 * HTTP and gRPC throughput with real RS256 signing and verification (ADR-082, ADR-101): the migration run, the `api`
 * and the `grpc` bundles are started as three real processes on a disposable SQLite file and a throwaway key, and
 * this process drives them as a client over loopback HTTP and mutual-TLS gRPC. No identity provider is involved: the
 * sessions are created through the application service, then every request goes through the real transport. The
 * numbers describe this machine, plain HTTP on loopback (TLS ends at the reverse proxy) and a client that shares
 * the host with the server; they are a regression signal for development, never a sizing figure.
 */
export const httpAndGrpcThroughput = async (scale: HttpLoadScale): Promise<ScenarioReport> => {
    check(httpLoadBundlesExist(), 'the bundles are missing: run `pnpm --filter @ffs2/iam build` first');
    check(scale.sessions >= Math.max(...scale.concurrencies), 'there must be one session per in-flight request');

    const workDirectory = mkdtempSync(join(loadDirectory(), 'ffs2-iam-http-load-'));
    const children: ChildProcess[] = [];

    try {
        return await withLoadDatabase(async database => {
            const environment = writeServerConfiguration(workDirectory, database.filename);

            execFileSync(process.execPath, [join(DIST, 'main-migrate.js')], { env: environment, stdio: 'ignore' });

            const refreshCredentials = seedSessions(database, scale.sessions);
            const apiPort = await freePort();
            const grpcPort = await freePort();
            const grpcCertificates = writeGrpcConfiguration(workDirectory, grpcPort);

            children.push(
                await startBundle('main-api.js', { ...environment, PORT: String(apiPort) }),
                await startBundle('main-grpc.js', {
                    ...environment,
                    PORT: String(await freePort()),
                    IAM_GRPC_CONFIGURATION_FILE: grpcCertificates.manifest,
                })
            );

            const results: LoadResult[] = [];
            const base = `http://127.0.0.1:${apiPort}`;
            const cookies = [...refreshCredentials];
            const tokens: string[] = Array.from({ length: scale.sessions }, () => '');
            const notes = 'api and grpc are separate processes; plain HTTP on loopback';

            // The first refresh of every session turns its credential into a first access token and warms the paths.
            for (let slot = 0; slot < scale.sessions; slot += 1) {
                await refresh(base, cookies, tokens, slot);
            }

            for (const concurrency of scale.concurrencies) {
                results.push(
                    await measureConcurrent(`GET /.well-known/jwks.json, ${concurrency} in flight`, scale.requestsPerSeries, concurrency, async () => {
                        const response = await fetch(`${base}/.well-known/jwks.json`);

                        check(response.status === 200, `jwks answered ${response.status}`);
                        await response.arrayBuffer();
                    }, 'no database, no signature: the cost of the framework alone')
                );
            }

            for (const concurrency of scale.concurrencies) {
                results.push(
                    await measureConcurrent(
                        `POST /auth/refresh, ${concurrency} in flight`,
                        scale.requestsPerSeries,
                        concurrency,
                        slot => refresh(base, cookies, tokens, slot),
                        `RS256 signature + credential rotation (one write transaction); ${notes}`
                    )
                );
            }

            for (const concurrency of scale.concurrencies) {
                results.push(
                    await measureConcurrent(
                        `GET /admin/roles with Bearer, ${concurrency} in flight`,
                        scale.requestsPerSeries,
                        concurrency,
                        async slot => {
                            const response = await fetch(`${base}/admin/roles`, { headers: { authorization: `Bearer ${tokens[slot]}` } });

                            check(response.status === 200, `admin roles answered ${response.status}`);
                            await response.arrayBuffer();
                        },
                        `RS256 verification + read-only access decision + page read; ${notes}`
                    )
                );
            }

            const client = grpcClient(grpcPort, grpcCertificates);

            try {
                for (const [label, permissionId, outcome] of [
                    ['allow', 'crm:contact.read', 'OUTCOME_ALLOWED'],
                    ['deny', 'crm:contact.write', 'OUTCOME_DENIED'],
                ] as const) {
                    for (const concurrency of scale.concurrencies) {
                        results.push(
                            await measureConcurrent(
                                `gRPC CheckPermission ${label}, ${concurrency} in flight`,
                                scale.requestsPerSeries,
                                concurrency,
                                async slot => {
                                    const response = await checkPermission(client, tokens[slot] ?? '', permissionId);

                                    check(response.outcome === outcome, `gRPC ${label} answered ${String(response.outcome)}`);
                                },
                                `mutual TLS on one reused channel; read-only decision`
                            )
                        );
                    }
                }
            } finally {
                client.close();
            }

            results.push(
                await measureConcurrent(
                    'gRPC CheckPermission allow, new mutual-TLS connection per call, 1 in flight',
                    scale.grpcHandshakes,
                    1,
                    async slot => {
                        const fresh = grpcClient(grpcPort, grpcCertificates);

                        try {
                            check((await checkPermission(fresh, tokens[slot] ?? '', 'crm:contact.read')).outcome === 'OUTCOME_ALLOWED', 'handshake call was not allowed');
                        } finally {
                            fresh.close();
                        }
                    },
                    'the cost of a TLS handshake on top of the decision'
                )
            );

            return { title: 'HTTP and gRPC with real RS256 signing (separate api and grpc processes, one client process)', results };
        });
    } finally {
        await Promise.all(children.map(stop));
        rmSync(workDirectory, { recursive: true, force: true });
    }
};

const refresh = async (base: string, cookies: string[], tokens: string[], slot: number): Promise<void> => {
    const response = await fetch(`${base}/auth/refresh`, {
        method: 'POST',
        headers: { origin: ORIGIN, 'content-type': 'application/json', cookie: `${REFRESH_COOKIE}=${cookies[slot]}` },
        body: '{}',
    });

    check(response.status === 200, `refresh answered ${response.status}`);

    const rotated = response.headers.getSetCookie().map(line => new RegExp(`^${REFRESH_COOKIE}=([^;]+)`).exec(line)?.[1]).find(value => value !== undefined);
    const body = (await response.json()) as { accessToken?: unknown };

    check(rotated !== undefined && typeof body.accessToken === 'string', 'refresh did not return a rotated credential and a token');
    cookies[slot] = rotated as string;
    tokens[slot] = body.accessToken as string;
};

/** The server configuration shared by the three processes: one throwaway RS256 key, one database, no provider. */
const writeServerConfiguration = (directory: string, databaseFile: string): NodeJS.ProcessEnv => {
    const keys = generateKeyPairSync('rsa', { modulusLength: 2_048 });
    const keyFile = join(directory, 'signing-key.pem');
    const jwksFile = join(directory, 'verification-jwks.json');
    const runtimeFile = join(directory, 'token-runtime.json');
    const publicJwk = keys.publicKey.export({ format: 'jwk' });

    writeFileSync(keyFile, keys.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
    writeFileSync(jwksFile, JSON.stringify({ keys: [{ kty: publicJwk.kty, kid: 'load-key', use: 'sig', alg: 'RS256', n: publicJwk.n, e: publicJwk.e }] }), { mode: 0o600 });
    writeFileSync(
        runtimeFile,
        JSON.stringify({ issuer: 'https://iam.load.test', audience: 'ffs2-api', keyId: 'load-key', privateKeyFile: keyFile, verificationJwksFile: jwksFile, operatorAudience: 'ffs2-operator' }),
        { mode: 0o600 }
    );

    return {
        PATH: process.env.PATH ?? '',
        NODE_ENV: 'production',
        IAM_DATABASE_PATH: databaseFile,
        IAM_CUSTOMER_ACCESS_TOKEN_RUNTIME_CONFIGURATION_FILE: runtimeFile,
        IAM_HUMAN_HTTP_PUBLIC_ORIGIN: ORIGIN,
        IAM_HUMAN_HTTP_SELECTION_PATH: '/select-customer',
        IAM_HUMAN_HTTP_SIGNED_IN_PATH: '/',
        // The access decision needs the human-login configuration for its clock bound, so a synthetic one is given. No
        // login is ever started, and nothing contacts this host.
        IAM_KEYCLOAK_HUMAN_LOGIN_CONNECTION_ID: CONNECTION_ID,
        IAM_KEYCLOAK_HUMAN_LOGIN_ISSUER: ISSUER,
        IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_ID: 'load-client',
        IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_SECRET: 'load-client-secret',
        IAM_KEYCLOAK_HUMAN_LOGIN_AUTHORIZATION_ENDPOINT: `${ISSUER}/protocol/openid-connect/auth`,
        IAM_KEYCLOAK_HUMAN_LOGIN_TOKEN_ENDPOINT: `${ISSUER}/protocol/openid-connect/token`,
        IAM_KEYCLOAK_HUMAN_LOGIN_JWKS_URI: `${ISSUER}/protocol/openid-connect/certs`,
        IAM_KEYCLOAK_HUMAN_LOGIN_REDIRECT_URI: `${ORIGIN}/auth/login/callback`,
        IAM_KEYCLOAK_HUMAN_LOGIN_CLOCK_UNCERTAINTY_MS: '1000',
    };
};

type GrpcCertificates = Readonly<{ manifest: string; serverCertificatePem: string; clientCertificatePem: string; clientKeyPem: string }>;

const writeGrpcConfiguration = (directory: string, port: number): GrpcCertificates => {
    const server = createSelfSignedTestCertificate({ commonName: 'iam', dnsNames: ['localhost'] });
    const client = createSelfSignedTestCertificate({ commonName: 'load-bc' });
    const write = (name: string, content: string): string => {
        const path = join(directory, name);

        writeFileSync(path, content, { mode: 0o600 });

        return path;
    };
    const manifest = write(
        'grpc.json',
        JSON.stringify({
            version: 1,
            listen: { host: '127.0.0.1', port },
            serverCertificateFile: write('grpc-server.pem', server.certificatePem),
            serverPrivateKeyFile: write('grpc-server.key', server.privateKeyPem),
            maxConcurrentCalls: 64,
            callers: [{ bcId: 'load-bc', certificateFiles: [write('grpc-client.pem', client.certificatePem)], methods: ['CheckPermission'], permissionNamespaces: ['crm'] }],
        })
    );

    return { manifest, serverCertificatePem: server.certificatePem, clientCertificatePem: client.certificatePem, clientKeyPem: client.privateKeyPem };
};

const grpcClient = (port: number, certificates: GrpcCertificates) => {
    const Constructor = loadIamAuthorizationClient();

    return new Constructor(
        `127.0.0.1:${port}`,
        ChannelCredentials.createSsl(Buffer.from(certificates.serverCertificatePem), Buffer.from(certificates.clientKeyPem), Buffer.from(certificates.clientCertificatePem)),
        { 'grpc.ssl_target_name_override': 'localhost' }
    );
};

const checkPermission = (client: ReturnType<typeof grpcClient>, userAccessToken: string, permissionId: string): Promise<{ outcome?: unknown }> =>
    new Promise((resolvePromise, reject) => {
        (client as unknown as Record<string, (...args: unknown[]) => void>).CheckPermission!(
            { userAccessToken, permissionId, target: { customer: {} }, requireRecentProof: false },
            { deadline: Date.now() + 10_000 },
            (error: Error | null, response?: { outcome?: unknown }) => (error === null ? resolvePromise(response ?? {}) : reject(error))
        );
    });

/** A customer with `sessions` users, each an IAM administrator and a reader of the `crm` catalog, each with one live session. */
const seedSessions = (database: LoadDatabase, sessions: number): string[] => {
    seedUsersAndCustomer(database, sessions);
    seed(database, connection => {
        connection.exec(`
            INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES ('operator-1', 'active', 1, 1);
            INSERT INTO platform_operator_bindings VALUES ('operator-1', 'active', 1, NULL);
        `);
    });

    const scope = { kind: 'customer', customerId: ALPHA } as const;
    const nowMs = Date.now();

    database.runtime.runInTransaction(transaction => {
        transaction.permissionCatalogs.applyCatalogImport({
            catalogNamespace: 'crm',
            resourceIdentifier: 'urn:ffs2:crm',
            revision: { catalogVersion: 1, manifestSha256: 'a'.repeat(64) },
            permissionIds: ['crm:contact.read', 'crm:contact.write'],
            importedAtMs: nowMs,
            importedByOperatorUserId: 'operator-1',
        });
        transaction.permissionCatalogs.replaceCustomerApproval({
            customerId: ALPHA,
            catalogNamespace: 'crm',
            permissionIds: ['crm:contact.read', 'crm:contact.write'],
            approvedAtMs: nowMs,
            approvedByOperatorUserId: 'operator-1',
        });
        transaction.roles.createRole({ roleId: 'role-iam-admin', name: 'customer-iam-admin', scope, permissionIds: [...CUSTOMER_IAM_ADMIN_PERMISSION_IDS], deniedPermissionIds: [], createdAtMs: nowMs });
        transaction.roles.createRole({ roleId: 'role-crm-reader', name: 'crm-reader', scope, permissionIds: ['crm:contact.read'], deniedPermissionIds: [], createdAtMs: nowMs });

        for (let index = 0; index < sessions; index += 1) {
            for (const roleId of ['role-iam-admin', 'role-crm-reader']) {
                transaction.roles.assignRoleToUser({ userId: `user-${index}`, roleId, scope, createdAtMs: nowMs });
            }
        }
    });

    const create = new CreateCustomerSessionService(
        database.runtime,
        { now: () => parseUnixTimestampSeconds(Math.floor(Date.now() / 1_000)) },
        new CatalogCustomerSessionAuditEventFactoryAdapter(uuids),
        uuids,
        new NodeRefreshCredentialAdapter()
    );

    return Array.from({ length: sessions }, (_, index) => {
        const userId = `user-${index}`;
        const result = create.execute({
            sessionId: uuids.generate(),
            userId,
            customerId: '1000000001',
            idleTimeoutMs: 3_600_000,
            refreshLifetimeMs: 3_600_000,
            absoluteExpiresAtMs: Date.now() + 3_600_000,
            authenticationConnectionId: CONNECTION_ID,
            verifiedAuthenticationEvidence: {
                issuer: ISSUER,
                subject: `subject-${userId}`,
                proof: { version: 1, method: 'webauthn', uv: true, authenticated_at_ms: Date.now() },
                timestampPrecisionMs: 1_000,
            },
            auditContext: { origin: 'internal' },
        });

        check(result.status === 'completed', `session ${index} was not created`);

        return result.status === 'completed' ? result.value.refreshCredential : '';
    });
};

/** Starts one bundle and waits for its `/health/ready` (the gRPC process is only ready once its mutual-TLS port is bound). */
const startBundle = async (bundle: string, environment: NodeJS.ProcessEnv): Promise<ChildProcess> => {
    const child = spawn(process.execPath, [join(DIST, bundle)], { env: environment, stdio: ['ignore', 'ignore', 'pipe'] });
    let diagnostics = '';

    child.stderr?.on('data', chunk => {
        // The first lines carry the cause of a startup failure; the stack that follows is noise.
        diagnostics = diagnostics.length < 1_200 ? diagnostics + String(chunk) : diagnostics;
    });

    const deadline = Date.now() + STARTUP_TIMEOUT_MS;
    const healthPort = Number(environment.PORT);

    for (;;) {
        check(child.exitCode === null, `${bundle} exited at startup: ${diagnostics.replaceAll(/\s+/g, ' ').slice(0, 600)}`);
        check(Date.now() < deadline, `${bundle} was not ready in time`);

        try {
            const ready = await fetch(`http://127.0.0.1:${healthPort}/health/ready`);

            if (ready.status === 200) {
                return child;
            }
        } catch {
            // Not listening yet.
        }

        await new Promise(resolvePromise => setTimeout(resolvePromise, 100));
    }
};

const stop = async (child: ChildProcess): Promise<void> => {
    if (child.exitCode !== null) {
        return;
    }

    await new Promise<void>(resolvePromise => {
        const timer = setTimeout(() => child.kill('SIGKILL'), 5_000);

        child.once('exit', () => {
            clearTimeout(timer);
            resolvePromise();
        });
        child.kill('SIGTERM');
    });
};

const freePort = (): Promise<number> =>
    new Promise((resolvePromise, reject) => {
        const probe = createServer();

        probe.once('error', reject);
        probe.listen(0, '127.0.0.1', () => {
            const address = probe.address();

            probe.close(() => (typeof address === 'object' && address !== null ? resolvePromise(address.port) : reject(new Error('No port.'))));
        });
    });
