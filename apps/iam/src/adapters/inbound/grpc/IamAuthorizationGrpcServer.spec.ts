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

import { X509Certificate } from 'node:crypto';
import { ChannelCredentials, Metadata, status, type Client, type ServiceError } from '@grpc/grpc-js';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AuthorizeAnyCustomerOperationResult } from '../../../application/authorization/AuthorizeCustomerOperationService';
import { parseUuidV7 } from '../../../types/UuidV7';
import type { GrpcServerConfiguration } from '../../outbound/config/GrpcServerConfiguration';
import { COORDINATION_ID_TRANSPORT_KEY } from '../coordination/coordinationIdTransportKey';
import { GrpcCoordinationIdMetadataAdapter } from './GrpcCoordinationIdMetadataAdapter';
import { createSelfSignedTestCertificate, type TestCertificate } from './GrpcTestCertificates';
import { IamAuthorizationGrpcServer } from './IamAuthorizationGrpcServer';
import { IamAuthorizationHandlers } from './IamAuthorizationHandlers';
import { loadIamAuthorizationClient } from './IamAuthorizationProto';
import { PinnedFingerprintBcCallerIdentityResolver } from './PinnedFingerprintBcCallerIdentityResolver';

const generatedId = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890cd');
const suppliedId = '018f47a2-7b3c-7def-8abc-1234567890ab';
const PRINCIPAL = { userId: 'user-1', sessionId: 'session-1', customerId: 'customer-1' } as const;

const fingerprint = (certificate: TestCertificate): string =>
    new X509Certificate(certificate.certificatePem).fingerprint256.replaceAll(':', '').toLowerCase();

type Call = (
    request: Record<string, unknown>,
    metadata?: Metadata
) => Promise<{ response?: Record<string, unknown> | undefined; error?: ServiceError | undefined; metadata?: Metadata | undefined }>;

describe('IamAuthorizationGrpcServer', () => {
    const server = createSelfSignedTestCertificate({ commonName: 'iam', dnsNames: ['localhost'] });
    const orders = createSelfSignedTestCertificate({ commonName: 'orders' });
    const ordersNext = createSelfSignedTestCertificate({ commonName: 'orders-next' });
    const billing = createSelfSignedTestCertificate({ commonName: 'billing' });
    const stranger = createSelfSignedTestCertificate({ commonName: 'stranger' });
    const clients: Client[] = [];
    let running: IamAuthorizationGrpcServer | undefined;
    let introspect: ReturnType<typeof vi.fn>;
    let execute: ReturnType<typeof vi.fn>;
    let executeAny: ReturnType<typeof vi.fn>;
    let executeMachine: ReturnType<typeof vi.fn>;
    let log: string[];

    const start = async (maxConcurrentCalls = 8): Promise<number> => {
        const configuration: GrpcServerConfiguration = {
            host: '127.0.0.1',
            port: 0,
            maxConcurrentCalls,
            serverCertificate: Buffer.from(server.certificatePem),
            serverPrivateKey: Buffer.from(server.privateKeyPem),
            trustedClientCertificates: Buffer.from([orders, ordersNext, billing].map(item => item.certificatePem).join('\n')),
            callers: [
                {
                    bcId: 'orders',
                    fingerprintsSha256: [fingerprint(orders), fingerprint(ordersNext)],
                    allowedMethods: new Set(['IntrospectSession', 'CheckPermission', 'CheckPermissions', 'CheckMachinePermission']),
                    allowedPermissionNamespaces: new Set(['orders']),
                    machineResource: 'urn:ffs2:bc:orders',
                },
                {
                    bcId: 'billing',
                    fingerprintsSha256: [fingerprint(billing)],
                    allowedMethods: new Set(['CheckPermission']),
                    allowedPermissionNamespaces: new Set(['billing']),
                },
            ],
        };

        running = new IamAuthorizationGrpcServer(
            configuration,
            new PinnedFingerprintBcCallerIdentityResolver(configuration.callers),
            new IamAuthorizationHandlers(
                { execute: introspect } as never,
                { execute, executeAny } as never,
                { execute: executeMachine } as never
            ),
            new GrpcCoordinationIdMetadataAdapter({ generate: () => generatedId }),
            line => log.push(line)
        );
        await running.onModuleInit();

        return running.port as number;
    };

    const connect = (port: number, identity?: TestCertificate): Call => {
        const Constructor = loadIamAuthorizationClient();
        const credentials = ChannelCredentials.createSsl(
            Buffer.from(server.certificatePem),
            identity === undefined ? null : Buffer.from(identity.privateKeyPem),
            identity === undefined ? null : Buffer.from(identity.certificatePem)
        );
        const client = new Constructor(`127.0.0.1:${port}`, credentials, { 'grpc.ssl_target_name_override': 'localhost' });

        clients.push(client);

        return (request, metadata = new Metadata()) =>
            new Promise(resolve => {
                const method = (client as unknown as Record<string, (...args: unknown[]) => { on(event: string, listener: (value: Metadata) => void): void }>);
                let initial: Metadata | undefined;
                const call = method[String(request.__method)]!(
                    request.__body,
                    metadata,
                    { deadline: Date.now() + 5_000 },
                    (error: ServiceError | null, response?: Record<string, unknown>) =>
                        resolve({ ...(error === null ? { response } : { error }), ...(initial === undefined ? {} : { metadata: initial }) })
                );

                call.on('metadata', value => {
                    initial = value;
                });
            });
    };

    const rpc = (call: Call, method: string, body: Record<string, unknown>, metadata?: Metadata) =>
        call({ __method: method, __body: body }, metadata);
    const allowed = { status: 'allowed', matchedPermissionId: 'orders:read', principal: PRINCIPAL } as unknown as AuthorizeAnyCustomerOperationResult;
    const target = { customer: {} };

    beforeEach(() => {
        log = [];
        introspect = vi.fn(async () => ({ status: 'authenticated', principal: { ...PRINCIPAL, userSecurityEpoch: 1 } }));
        execute = vi.fn(async () => ({ status: 'allowed', principal: PRINCIPAL }));
        executeAny = vi.fn(async () => allowed);
        executeMachine = vi.fn(async () => ({
            status: 'allowed',
            principal: { servicePrincipalId: 'sp-1', bindingId: 'binding-1', customerId: 'customer-1', tokenId: 'jti-1' },
        }));
    });

    afterEach(async () => {
        for (const client of clients.splice(0)) {
            client.close();
        }

        await running?.onModuleDestroy();
        running = undefined;
    });

    it('answers a pinned BC over mutual TLS with the decision and the correlation id', async () => {
        const call = connect(await start(), orders);
        const result = await rpc(call, 'CheckPermission', { userAccessToken: 'token', permissionId: 'orders:read', target, requireRecentProof: true });

        expect(result.response).toMatchObject({ outcome: 'OUTCOME_ALLOWED', principal: PRINCIPAL });
        expect(result.metadata?.get(COORDINATION_ID_TRANSPORT_KEY)).toEqual([generatedId]);
        expect(execute).toHaveBeenCalledWith({
            accessToken: 'token',
            permissionId: 'orders:read',
            target: { kind: 'customer' },
            requireRecentProof: true,
        });
    });

    it('keeps a caller-supplied correlation id and refuses a malformed one', async () => {
        const call = connect(await start(), orders);
        const supplied = new Metadata();

        supplied.set(COORDINATION_ID_TRANSPORT_KEY, suppliedId);

        const kept = await rpc(call, 'CheckPermission', { userAccessToken: 't', permissionId: 'orders:read', target }, supplied);

        expect(kept.metadata?.get(COORDINATION_ID_TRANSPORT_KEY)).toEqual([suppliedId]);

        const bad = new Metadata();

        bad.set(COORDINATION_ID_TRANSPORT_KEY, 'not-a-uuid');

        const refused = await rpc(call, 'CheckPermission', { userAccessToken: 't', permissionId: 'orders:read', target }, bad);

        expect(refused.error?.code).toBe(status.INVALID_ARGUMENT);
        expect(execute).toHaveBeenCalledTimes(1);
    });

    it('refuses a client without a certificate and one that is not pinned, before any decision', async () => {
        const port = await start();

        for (const identity of [undefined, stranger]) {
            const result = await rpc(connect(port, identity), 'CheckPermission', { userAccessToken: 't', permissionId: 'orders:read', target });

            expect(result.response).toBeUndefined();
            expect(result.error?.code).toBe(status.UNAVAILABLE);
        }

        expect(execute).not.toHaveBeenCalled();
    });

    it('accepts either certificate of a rotating BC and gives each BC only its own methods and namespaces', async () => {
        const port = await start();
        const next = await rpc(connect(port, ordersNext), 'IntrospectSession', { userAccessToken: 't' });

        expect(next.response).toMatchObject({ active: true, principal: PRINCIPAL });

        const billingCall = connect(port, billing);
        const forbiddenMethod = await rpc(billingCall, 'CheckPermissions', { userAccessToken: 't', permissionIds: ['billing:read'], target });
        const forbiddenIntrospection = await rpc(billingCall, 'IntrospectSession', { userAccessToken: 't' });
        const otherCatalog = await rpc(billingCall, 'CheckPermission', { userAccessToken: 't', permissionId: 'orders:read', target });
        const iamCatalog = await rpc(billingCall, 'CheckPermission', { userAccessToken: 't', permissionId: 'bc-iam:users.read', target });
        const own = await rpc(billingCall, 'CheckPermission', { userAccessToken: 't', permissionId: 'billing:read', target });

        expect(forbiddenMethod.error?.code).toBe(status.PERMISSION_DENIED);
        expect(forbiddenIntrospection.error?.code).toBe(status.PERMISSION_DENIED);
        expect(otherCatalog.error?.code).toBe(status.PERMISSION_DENIED);
        expect(iamCatalog.error?.code).toBe(status.PERMISSION_DENIED);
        expect(own.response?.outcome).toBe('OUTCOME_ALLOWED');
        expect(execute).toHaveBeenCalledTimes(1);
        expect(introspect).toHaveBeenCalledTimes(1);
    });

    it('treats malformed requests as the calling BC defect, never as a user decision', async () => {
        const call = connect(await start(), orders);
        const bodies: Array<[string, Record<string, unknown>]> = [
            ['CheckPermission', { userAccessToken: 't', permissionId: 'Orders:Read', target }],
            ['CheckPermission', { userAccessToken: 't', permissionId: 'orders:*', target }],
            ['CheckPermission', { userAccessToken: 't', permissionId: 'orders:read' }],
            ['CheckPermission', { userAccessToken: 'x'.repeat(8 * 1024 + 1), permissionId: 'orders:read', target }],
            ['CheckPermissions', { userAccessToken: 't', permissionIds: [], target }],
            ['CheckPermissions', { userAccessToken: 't', permissionIds: ['orders:read', 'orders:read'], target }],
            [
                'CheckPermissions',
                { userAccessToken: 't', permissionIds: Array.from({ length: 17 }, (_, index) => `orders:p${index}`), target },
            ],
        ];

        for (const [method, body] of bodies) {
            expect((await rpc(call, method, body)).error?.code, JSON.stringify(body).slice(0, 80)).toBe(status.INVALID_ARGUMENT);
        }

        expect(execute).not.toHaveBeenCalled();
        expect(executeAny).not.toHaveBeenCalled();
    });

    it('maps every kind of authorization result into the body of a successful call', async () => {
        const call = connect(await start(), orders);

        execute.mockResolvedValueOnce({ status: 'denied', reason: 'explicit-deny' });
        execute.mockResolvedValueOnce({ status: 'unauthenticated' });
        executeAny.mockResolvedValueOnce({ status: 'denied', reason: 'recent-proof-required' });
        introspect.mockResolvedValueOnce({ status: 'unauthenticated' });

        expect((await rpc(call, 'CheckPermission', { userAccessToken: 't', permissionId: 'orders:read', target })).response).toMatchObject({
            outcome: 'OUTCOME_DENIED',
            reason: 'DENIAL_REASON_EXPLICIT_DENY',
        });
        expect((await rpc(call, 'CheckPermission', { userAccessToken: 't', permissionId: 'orders:read', target })).response).toMatchObject({
            outcome: 'OUTCOME_UNAUTHENTICATED',
        });
        expect(
            (await rpc(call, 'CheckPermissions', { userAccessToken: 't', permissionIds: ['orders:read', 'orders:write'], target: { tenant: { tenantId: 'tenant-1' } } })).response
        ).toMatchObject({ outcome: 'OUTCOME_DENIED', reason: 'DENIAL_REASON_RECENT_PROOF_REQUIRED' });
        expect((await rpc(call, 'IntrospectSession', { userAccessToken: 't' })).response).toMatchObject({ active: false });
        expect(executeAny).toHaveBeenCalledWith({
            accessToken: 't',
            permissionIds: ['orders:read', 'orders:write'],
            target: { kind: 'tenant', tenantId: 'tenant-1' },
            requireRecentProof: false,
        });

        const matched = await rpc(call, 'CheckPermissions', { userAccessToken: 't', permissionIds: ['orders:read', 'orders:write'], target });

        expect(matched.response).toMatchObject({ outcome: 'OUTCOME_ALLOWED', matchedPermissionId: 'orders:read', principal: PRINCIPAL });
    });

    it('decides a machine token for the calling BC audience only and never exposes the token id', async () => {
        const call = connect(await start(), orders);
        const result = await rpc(call, 'CheckMachinePermission', { machineAccessToken: 'machine-token', permissionId: 'orders:read', target });

        expect(result.response).toMatchObject({
            outcome: 'OUTCOME_ALLOWED',
            principal: { servicePrincipalId: 'sp-1', bindingId: 'binding-1', customerId: 'customer-1' },
        });
        expect(JSON.stringify(result.response)).not.toContain('jti-1');
        expect(executeMachine).toHaveBeenCalledWith({
            accessToken: 'machine-token',
            expectedResource: 'urn:ffs2:bc:orders',
            permissionId: 'orders:read',
            target: { kind: 'customer' },
        });

        // Nothing in the request can name another audience: unknown fields are not part of the contract.
        await rpc(call, 'CheckMachinePermission', {
            machineAccessToken: 't',
            permissionId: 'orders:read',
            target: { tenant: { tenantId: 'tenant-1' } },
            expectedResource: 'urn:ffs2:bc:billing',
        });
        expect(executeMachine).toHaveBeenLastCalledWith({
            accessToken: 't',
            expectedResource: 'urn:ffs2:bc:orders',
            permissionId: 'orders:read',
            target: { kind: 'tenant', tenantId: 'tenant-1' },
        });
        expect(execute).not.toHaveBeenCalled();
    });

    it('maps machine results into the body, and unavailability into UNAVAILABLE', async () => {
        const call = connect(await start(), orders);
        const body = { machineAccessToken: 't', permissionId: 'orders:read', target };

        executeMachine.mockResolvedValueOnce({ status: 'denied', reason: 'token-scope-not-granted' });
        executeMachine.mockResolvedValueOnce({ status: 'denied', reason: 'permission-not-for-audience' });
        executeMachine.mockResolvedValueOnce({ status: 'unauthenticated' });
        executeMachine.mockResolvedValueOnce({ status: 'temporarily-unavailable' });

        expect((await rpc(call, 'CheckMachinePermission', body)).response).toMatchObject({
            outcome: 'OUTCOME_DENIED',
            reason: 'MACHINE_DENIAL_REASON_TOKEN_SCOPE_NOT_GRANTED',
        });
        expect((await rpc(call, 'CheckMachinePermission', body)).response).toMatchObject({
            outcome: 'OUTCOME_DENIED',
            reason: 'MACHINE_DENIAL_REASON_PERMISSION_NOT_FOR_AUDIENCE',
        });
        expect((await rpc(call, 'CheckMachinePermission', body)).response).toMatchObject({ outcome: 'OUTCOME_UNAUTHENTICATED' });

        const unavailable = await rpc(call, 'CheckMachinePermission', body);

        expect(unavailable.response).toBeUndefined();
        expect(unavailable.error?.code).toBe(status.UNAVAILABLE);
        expect(log).toEqual([JSON.stringify({ component: 'iam', type: 'grpc-technical-failure', method: 'CheckMachinePermission' })]);
    });

    it('gives machine decisions only to a BC allowed to ask, in its own namespaces and with a well-formed request', async () => {
        const port = await start();
        const billingCall = connect(port, billing);
        const forbidden = await rpc(billingCall, 'CheckMachinePermission', { machineAccessToken: 't', permissionId: 'billing:read', target });
        const ordersCall = connect(port, orders);
        const otherCatalog = await rpc(ordersCall, 'CheckMachinePermission', { machineAccessToken: 't', permissionId: 'billing:read', target });
        const iamCatalog = await rpc(ordersCall, 'CheckMachinePermission', { machineAccessToken: 't', permissionId: 'bc-iam:users.read', target });

        expect(forbidden.error?.code).toBe(status.PERMISSION_DENIED);
        expect(otherCatalog.error?.code).toBe(status.PERMISSION_DENIED);
        expect(iamCatalog.error?.code).toBe(status.PERMISSION_DENIED);

        const bodies: Array<Record<string, unknown>> = [
            { machineAccessToken: 't', permissionId: 'orders:*', target },
            { machineAccessToken: 't', permissionId: 'orders:read' },
            { machineAccessToken: 'x'.repeat(8 * 1024 + 1), permissionId: 'orders:read', target },
        ];

        for (const body of bodies) {
            expect((await rpc(ordersCall, 'CheckMachinePermission', body)).error?.code).toBe(status.INVALID_ARGUMENT);
        }

        expect(executeMachine).not.toHaveBeenCalled();
    });

    it('reports whether the port is bound, for readiness', async () => {
        const port = await start();

        expect(port).toBeGreaterThan(0);
        expect(running?.bound).toBe(true);
        await running?.onModuleDestroy();
        expect(running?.bound).toBe(false);
    });

    it('rejects calls over the admission limit at once instead of queueing or deciding them', async () => {
        let release: () => void = () => undefined;

        execute.mockImplementationOnce(
            () =>
                new Promise(resolve => {
                    release = () => resolve({ status: 'allowed', principal: PRINCIPAL });
                })
        );

        const call = connect(await start(1), orders);
        const first = rpc(call, 'CheckPermission', { userAccessToken: 't', permissionId: 'orders:read', target });

        await vi.waitFor(() => expect(execute).toHaveBeenCalledTimes(1));

        const second = await rpc(call, 'CheckPermission', { userAccessToken: 't', permissionId: 'orders:read', target });

        expect(second.error?.code).toBe(status.RESOURCE_EXHAUSTED);
        expect(execute).toHaveBeenCalledTimes(1);

        release();

        expect((await first).response?.outcome).toBe('OUTCOME_ALLOWED');
        expect((await rpc(call, 'CheckPermission', { userAccessToken: 't', permissionId: 'orders:read', target })).response?.outcome).toBe('OUTCOME_ALLOWED');
    });

    it('answers a technical failure with UNAVAILABLE, never a fabricated allow or deny, and logs no detail', async () => {
        const call = connect(await start(), orders);

        execute.mockRejectedValueOnce(new Error('SQLITE_BUSY: secret path /var/lib/iam'));

        const result = await rpc(call, 'CheckPermission', { userAccessToken: 'secret-token', permissionId: 'orders:read', target });

        expect(result.response).toBeUndefined();
        expect(result.error?.code).toBe(status.UNAVAILABLE);
        expect(result.error?.details).toBe('IAM authorization is temporarily unavailable.');
        expect(log).toEqual([JSON.stringify({ component: 'iam', type: 'grpc-technical-failure', method: 'CheckPermission' })]);
        expect(log.join()).not.toContain('secret');
    });
});
