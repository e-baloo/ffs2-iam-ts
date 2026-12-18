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

import { createHash } from 'node:crypto';
import {
    Metadata,
    Server,
    ServerCredentials,
    status,
    type sendUnaryData,
    type ServerUnaryCall,
    type ServiceError,
    type UntypedServiceImplementation,
} from '@grpc/grpc-js';
import type { OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import type { AuthenticatedBcCaller, BcCallerIdentityResolverPort } from '../../../application/ports/BcCallerIdentityResolverPort';
import type { GrpcServerConfiguration } from '../../outbound/config/GrpcServerConfiguration';
import { COORDINATION_ID_TRANSPORT_KEY } from '../coordination/coordinationIdTransportKey';
import type { GrpcCoordinationIdMetadataAdapter } from './GrpcCoordinationIdMetadataAdapter';
import { GrpcStatusError, type IamAuthorizationHandlers } from './IamAuthorizationHandlers';
import { loadIamAuthorizationServiceDefinition } from './IamAuthorizationProto';

/** Longest request message accepted: one token, a bounded group of PermissionIds and a target. */
const MAX_RECEIVE_MESSAGE_BYTES = 64 * 1024;
const SHUTDOWN_GRACE_MS = 5_000;
const TECHNICAL_FAILURE_MESSAGE = 'IAM authorization is temporarily unavailable.';

type MethodName = 'IntrospectSession' | 'CheckPermission' | 'CheckPermissions' | 'CheckMachinePermission';
type Handle<Request, Response> = (request: Request, caller: AuthenticatedBcCaller) => Promise<Response>;

/**
 * The inter-BC gRPC transport of the authorization decisions (ADR-099). Mutual TLS is mandatory: the transport only
 * completes a handshake with a client certificate that is pinned in the configuration, and each call is then bound
 * to one BC by the certificate fingerprint, never by anything in the request. A BC can call only the methods and
 * ask only about the PermissionId namespaces its entry allows. Admission is bounded: at the limit a call is
 * rejected at once with `RESOURCE_EXHAUSTED` before any authorization work, never queued and never turned into a
 * decision. A technical failure is `UNAVAILABLE`, never an invented allow or deny.
 */
export class IamAuthorizationGrpcServer implements OnModuleInit, OnModuleDestroy {
    private server: Server | undefined;
    private inFlight = 0;
    private listeningPort: number | undefined;

    constructor(
        private readonly configuration: GrpcServerConfiguration,
        private readonly resolver: BcCallerIdentityResolverPort,
        private readonly handlers: IamAuthorizationHandlers,
        private readonly coordination: GrpcCoordinationIdMetadataAdapter,
        private readonly write: (line: string) => void = line => process.stderr.write(`${line}\n`)
    ) {}

    /** The bound port; useful when the configuration asked the operating system for one. */
    get port(): number | undefined {
        return this.listeningPort;
    }

    /** True from the moment the mutual-TLS port is bound until shutdown starts (readiness, ADR-102). */
    get bound(): boolean {
        return this.server !== undefined;
    }

    async onModuleInit(): Promise<void> {
        const server = new Server({ 'grpc.max_receive_message_length': MAX_RECEIVE_MESSAGE_BYTES });

        server.addService(loadIamAuthorizationServiceDefinition(), this.implementation());

        const credentials = ServerCredentials.createSsl(
            this.configuration.trustedClientCertificates,
            [{ private_key: this.configuration.serverPrivateKey, cert_chain: this.configuration.serverCertificate }],
            true
        );

        this.listeningPort = await new Promise<number>((resolve, reject) => {
            server.bindAsync(`${this.configuration.host}:${this.configuration.port}`, credentials, (error, port) =>
                error === null ? resolve(port) : reject(error)
            );
        });
        this.server = server;
    }

    async onModuleDestroy(): Promise<void> {
        const server = this.server;

        this.server = undefined;

        if (server === undefined) {
            return;
        }

        await new Promise<void>(resolve => {
            const timer = setTimeout(() => {
                server.forceShutdown();
                resolve();
            }, SHUTDOWN_GRACE_MS);

            timer.unref();
            server.tryShutdown(() => {
                clearTimeout(timer);
                resolve();
            });
        });
    }

    private implementation(): UntypedServiceImplementation {
        return {
            IntrospectSession: this.unary('IntrospectSession', request => this.handlers.introspectSession(request)),
            CheckPermission: this.unary('CheckPermission', (request, caller) => this.handlers.checkPermission(request, caller)),
            CheckPermissions: this.unary('CheckPermissions', (request, caller) => this.handlers.checkPermissions(request, caller)),
            CheckMachinePermission: this.unary('CheckMachinePermission', (request, caller) =>
                this.handlers.checkMachinePermission(request, caller)
            ),
        };
    }

    private unary<Request, Response>(method: MethodName, handle: Handle<Request, Response>) {
        return (call: ServerUnaryCall<Request, Response>, callback: sendUnaryData<Response>): void => {
            void this.dispatch(method, call, callback, handle);
        };
    }

    private async dispatch<Request, Response>(
        method: MethodName,
        call: ServerUnaryCall<Request, Response>,
        callback: sendUnaryData<Response>,
        handle: Handle<Request, Response>
    ): Promise<void> {
        let admitted = false;

        try {
            const caller = this.authenticate(call);

            if (!caller.allowedMethods.has(method)) {
                throw new GrpcStatusError(status.PERMISSION_DENIED, 'The caller may not call this method.');
            }

            if (this.inFlight >= this.configuration.maxConcurrentCalls) {
                throw new GrpcStatusError(status.RESOURCE_EXHAUSTED, 'IAM authorization is over capacity; retry later.');
            }

            this.inFlight += 1;
            admitted = true;
            call.sendMetadata(this.correlate(call.metadata));

            callback(null, await handle(call.request, caller));
        } catch (error) {
            callback(this.toServiceError(method, error));
        } finally {
            if (admitted) {
                this.inFlight -= 1;
            }
        }
    }

    /** Binds the verified peer certificate to a BC; anything unknown is unauthenticated. */
    private authenticate(call: ServerUnaryCall<unknown, unknown>): AuthenticatedBcCaller {
        const raw = call.getAuthContext().sslPeerCertificate?.raw;
        const caller =
            raw === undefined
                ? undefined
                : this.resolver.resolve({ fingerprintSha256: createHash('sha256').update(raw).digest('hex') });

        if (caller === undefined) {
            throw new GrpcStatusError(status.UNAUTHENTICATED, 'The caller is not recognised.');
        }

        return caller;
    }

    private correlate(metadata: Metadata): Metadata {
        let coordinationId: string;

        try {
            coordinationId = this.coordination.resolveIncoming(metadata);
        } catch {
            throw new GrpcStatusError(status.INVALID_ARGUMENT, 'The coordination ID is invalid.');
        }

        const response = new Metadata();

        response.set(COORDINATION_ID_TRANSPORT_KEY, coordinationId);

        return response;
    }

    private toServiceError(method: MethodName, error: unknown): ServiceError {
        if (error instanceof GrpcStatusError) {
            return { name: 'Error', code: error.code, details: error.message, message: error.message, metadata: new Metadata() };
        }

        try {
            this.write(JSON.stringify({ component: 'iam', type: 'grpc-technical-failure', method }));
        } catch {
            // Diagnostics are best effort and never change the answer.
        }

        return {
            name: 'Error',
            code: status.UNAVAILABLE,
            details: TECHNICAL_FAILURE_MESSAGE,
            message: TECHNICAL_FAILURE_MESSAGE,
            metadata: new Metadata(),
        };
    }
}
