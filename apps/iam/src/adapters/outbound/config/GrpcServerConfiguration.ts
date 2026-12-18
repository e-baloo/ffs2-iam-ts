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

import { createPrivateKey, X509Certificate } from 'node:crypto';
import { closeSync, fstatSync, openSync, readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { z } from 'zod';
import { isValidMachineResourceIdentifier } from '../../../domain/authorization/MachineTokenAudience';
import { RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE } from '../../../domain/authorization/PermissionCatalogManifest';
import type { PinnedBcCaller } from '../../inbound/grpc/PinnedFingerprintBcCallerIdentityResolver';

const CONFIGURATION_FILE = 'IAM_GRPC_CONFIGURATION_FILE';
const INVALID_CONFIGURATION_MESSAGE = 'The IAM gRPC configuration is invalid.';
const MAX_FILE_BYTES = 64 * 1024;

/** The gRPC methods a caller can be allowed to call; anything else in a manifest is a typo and fails startup. */
export const IAM_GRPC_METHODS = Object.freeze(['IntrospectSession', 'CheckPermission', 'CheckPermissions', 'CheckMachinePermission'] as const);
export const DEFAULT_GRPC_MAX_CONCURRENT_CALLS = 64;

const slug = z.string().regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/).max(64);
const absolutePath = z.string().min(1).max(1_024).refine(isAbsolute);

const configurationSchema = z
    .object({
        version: z.literal(1),
        listen: z
            .object({ host: z.string().min(1).max(255), port: z.number().int().min(1).max(65_535) })
            .strict()
            .default({ host: '0.0.0.0', port: 50_051 }),
        serverCertificateFile: absolutePath,
        serverPrivateKeyFile: absolutePath,
        maxConcurrentCalls: z.number().int().min(1).max(1_024).default(DEFAULT_GRPC_MAX_CONCURRENT_CALLS),
        callers: z
            .array(
                z
                    .object({
                        bcId: slug,
                        // At most two: the current certificate and the next one during a rotation.
                        certificateFiles: z.array(absolutePath).min(1).max(2),
                        methods: z.array(z.enum(IAM_GRPC_METHODS)).min(1).max(IAM_GRPC_METHODS.length),
                        permissionNamespaces: z.array(slug).min(1).max(64),
                        // The exact audience of the machine tokens this BC consumes; required by, and only allowed
                        // with, `CheckMachinePermission`.
                        machineResource: z.string().refine(isValidMachineResourceIdentifier).optional(),
                    })
                    .strict()
            )
            .min(1)
            .max(256),
    })
    .strict();

export type GrpcServerConfiguration = Readonly<{
    host: string;
    /** `0` asks the operating system for a free port; only an injected test configuration uses it. */
    port: number;
    maxConcurrentCalls: number;
    serverCertificate: Buffer;
    serverPrivateKey: Buffer;
    /** Every pinned client certificate, as the transport's trust anchors (self-signed leaves, never CAs). */
    trustedClientCertificates: Buffer;
    callers: readonly PinnedBcCaller[];
}>;

/**
 * Reads the optional inter-BC gRPC configuration (ADR-099). Absent means the transport is off: IAM never opens a
 * gRPC port implicitly. The file names the server identity and, for each calling BC, the pinned client
 * certificates (at most two, for rotation), the methods it may call and the PermissionId namespaces it may ask
 * about. Anything unknown, duplicated, ambiguous or unreadable fails startup with one generic message that never
 * echoes a path, a key or a certificate. A change needs a restart: the transport cannot swap its trust anchors.
 */
export const readGrpcServerConfiguration = (
    environment: NodeJS.ProcessEnv = process.env
): GrpcServerConfiguration | undefined => {
    const path = environment[CONFIGURATION_FILE];

    if (path === undefined) {
        return undefined;
    }

    try {
        return build(path);
    } catch {
        throw new Error(INVALID_CONFIGURATION_MESSAGE);
    }
};

const build = (path: string): GrpcServerConfiguration => {
    if (!isAbsolute(path)) {
        throw new Error('relative');
    }

    const parsed = configurationSchema.parse(JSON.parse(readBounded(path).toString('utf8')));
    const bcIds = new Set<string>();
    const fingerprints = new Set<string>();
    const subjects = new Set<string>();
    const machineResources = new Set<string>();
    const trusted: string[] = [];
    const callers = parsed.callers.map((caller): PinnedBcCaller => {
        if (bcIds.has(caller.bcId)) {
            throw new Error('duplicate caller');
        }

        bcIds.add(caller.bcId);

        const namespaces = new Set(caller.permissionNamespaces);

        if (namespaces.has(RESERVED_IAM_PERMISSION_CATALOG_NAMESPACE) || namespaces.size !== caller.permissionNamespaces.length) {
            throw new Error('namespaces');
        }

        const methods = new Set<string>(caller.methods);

        if (methods.size !== caller.methods.length) {
            throw new Error('methods');
        }

        // A machine decision always needs the BC's own audience, and an audience is never shared by two BCs, so
        // one BC can never validate a token issued for another.
        if (
            methods.has('CheckMachinePermission') !== (caller.machineResource !== undefined) ||
            (caller.machineResource !== undefined && machineResources.has(caller.machineResource))
        ) {
            throw new Error('machine resource');
        }

        if (caller.machineResource !== undefined) {
            machineResources.add(caller.machineResource);
        }

        const callerFingerprints = caller.certificateFiles.map(file => {
            const pem = readBounded(file);
            const certificate = new X509Certificate(pem);

            // A pinned certificate is its own trust anchor: it must be a self-signed leaf, never a CA that
            // would vouch for anything else.
            if (certificate.ca || !certificate.checkIssued(certificate)) {
                throw new Error('not a self-signed leaf');
            }

            const fingerprint = certificate.fingerprint256.replaceAll(':', '').toLowerCase();

            // Trust anchors are looked up by subject name: two pinned certificates with one name can make the
            // handshake pick the wrong one, so a rotation certificate must carry a distinct subject.
            if (fingerprints.has(fingerprint) || subjects.has(certificate.subject)) {
                throw new Error('duplicate certificate');
            }

            fingerprints.add(fingerprint);
            subjects.add(certificate.subject);
            trusted.push(certificate.toString());

            return fingerprint;
        });

        return Object.freeze({
            bcId: caller.bcId,
            fingerprintsSha256: Object.freeze(callerFingerprints),
            allowedMethods: new Set(methods),
            allowedPermissionNamespaces: new Set(namespaces),
            ...(caller.machineResource === undefined ? {} : { machineResource: caller.machineResource }),
        });
    });

    const serverCertificate = readBounded(parsed.serverCertificateFile);
    const serverPrivateKey = readBounded(parsed.serverPrivateKeyFile);

    // Fails now, not at the first handshake, when the key does not belong to the certificate.
    if (!new X509Certificate(serverCertificate).checkPrivateKey(createPrivateKey(serverPrivateKey))) {
        throw new Error('server key mismatch');
    }

    return Object.freeze({
        host: parsed.listen.host,
        port: parsed.listen.port,
        maxConcurrentCalls: parsed.maxConcurrentCalls,
        serverCertificate,
        serverPrivateKey,
        trustedClientCertificates: Buffer.from(trusted.join('\n'), 'utf8'),
        callers: Object.freeze(callers),
    });
};

const readBounded = (path: string): Buffer => {
    const descriptor = openSync(path, 'r');

    try {
        const stats = fstatSync(descriptor);

        if (!stats.isFile() || stats.size === 0 || stats.size > MAX_FILE_BYTES) {
            throw new Error('unreadable');
        }

        return readFileSync(descriptor);
    } finally {
        closeSync(descriptor);
    }
};
