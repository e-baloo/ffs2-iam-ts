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
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createSelfSignedTestCertificate } from '../../inbound/grpc/GrpcTestCertificates';
import { readGrpcServerConfiguration } from './GrpcServerConfiguration';

const MESSAGE = 'The IAM gRPC configuration is invalid.';

describe('readGrpcServerConfiguration', () => {
    let directory: string;
    const files: Record<string, string> = {};

    const write = (name: string, content: string): string => {
        const path = join(directory, name);

        writeFileSync(path, content);

        return path;
    };

    const manifest = (overrides: Record<string, unknown> = {}, caller: Record<string, unknown> = {}) => ({
        version: 1,
        listen: { host: '127.0.0.1', port: 50_051 },
        serverCertificateFile: files.serverCertificate,
        serverPrivateKeyFile: files.serverKey,
        callers: [
            {
                bcId: 'orders',
                certificateFiles: [files.orders],
                methods: ['CheckPermission', 'CheckPermissions'],
                permissionNamespaces: ['orders'],
                ...caller,
            },
        ],
        ...overrides,
    });

    const read = (value: unknown) =>
        readGrpcServerConfiguration({ IAM_GRPC_CONFIGURATION_FILE: write('grpc.json', JSON.stringify(value)) });

    beforeEach(() => {
        directory = mkdtempSync(join(tmpdir(), 'iam-grpc-config-'));

        const server = createSelfSignedTestCertificate({ commonName: 'iam', dnsNames: ['localhost'] });
        const orders = createSelfSignedTestCertificate({ commonName: 'orders' });

        files.serverCertificate = write('server.pem', server.certificatePem);
        files.serverKey = write('server.key', server.privateKeyPem);
        files.orders = write('orders.pem', orders.certificatePem);
        files.ordersNext = write('orders-next.pem', createSelfSignedTestCertificate({ commonName: 'orders-next' }).certificatePem);
        files.sameSubject = write('same-subject.pem', createSelfSignedTestCertificate({ commonName: 'orders' }).certificatePem);
        files.billing = write('billing.pem', createSelfSignedTestCertificate({ commonName: 'billing' }).certificatePem);
        files.authority = write(
            'authority.pem',
            createSelfSignedTestCertificate({ commonName: 'ca', certificateAuthority: true }).certificatePem
        );
        files.otherKey = write('other.key', createSelfSignedTestCertificate({ commonName: 'x' }).privateKeyPem);
    });

    afterEach(() => rmSync(directory, { recursive: true, force: true }));

    it('is off when no file is configured', () => {
        expect(readGrpcServerConfiguration({})).toBeUndefined();
    });

    it('pins each caller by the SHA-256 fingerprint of its certificates and trusts exactly those', () => {
        const configuration = read(
            manifest(
                {},
                { certificateFiles: [files.orders, files.ordersNext] }
            )
        );

        expect(configuration).toBeDefined();
        expect(configuration?.host).toBe('127.0.0.1');
        expect(configuration?.port).toBe(50_051);
        expect(configuration?.maxConcurrentCalls).toBe(64);

        const [caller] = configuration?.callers ?? [];
        const expected = [files.orders, files.ordersNext].map(file =>
            new X509Certificate(readPem(file!)).fingerprint256.replaceAll(':', '').toLowerCase()
        );

        expect(caller?.bcId).toBe('orders');
        expect(caller?.fingerprintsSha256).toEqual(expected);
        expect([...(caller?.allowedMethods ?? [])]).toEqual(['CheckPermission', 'CheckPermissions']);
        expect([...(caller?.allowedPermissionNamespaces ?? [])]).toEqual(['orders']);
        expect(configuration?.trustedClientCertificates.toString().match(/BEGIN CERTIFICATE/g)).toHaveLength(2);
    });

    it('derives the machine audience of a BC from its entry and requires it for machine decisions only', () => {
        const [caller] =
            read(manifest({}, { methods: ['CheckMachinePermission'], machineResource: 'urn:ffs2:bc:orders' }))?.callers ?? [];

        expect(caller?.machineResource).toBe('urn:ffs2:bc:orders');
        expect([...(caller?.allowedMethods ?? [])]).toEqual(['CheckMachinePermission']);
        expect(read(manifest())?.callers[0]).not.toHaveProperty('machineResource');
    });

    it('fails closed on every malformed or ambiguous manifest with one generic message', () => {
        const cases: Record<string, unknown> = {
            'unknown key': manifest({ extra: true }),
            'wrong version': manifest({ version: 2 }),
            'no caller': manifest({ callers: [] }),
            'unknown method': manifest({}, { methods: ['DeleteEverything'] }),
            'no method': manifest({}, { methods: [] }),
            'duplicate method': manifest({}, { methods: ['CheckPermission', 'CheckPermission'] }),
            'reserved namespace': manifest({}, { permissionNamespaces: ['bc-iam'] }),
            'wildcard namespace': manifest({}, { permissionNamespaces: ['orders*'] }),
            'duplicate namespace': manifest({}, { permissionNamespaces: ['orders', 'orders'] }),
            'three certificates': manifest({}, { certificateFiles: [files.orders, files.ordersNext, files.billing] }),
            'no certificate': manifest({}, { certificateFiles: [] }),
            'relative certificate path': manifest({}, { certificateFiles: ['orders.pem'] }),
            'missing certificate file': manifest({}, { certificateFiles: [join(directory, 'absent.pem')] }),
            'certificate authority': manifest({}, { certificateFiles: [files.authority] }),
            'two certificates with the same subject': manifest({}, { certificateFiles: [files.orders, files.sameSubject] }),
            'same certificate twice': manifest({}, { certificateFiles: [files.orders, files.orders] }),
            'certificate shared by two callers': manifest({
                callers: [
                    { bcId: 'orders', certificateFiles: [files.orders], methods: ['CheckPermission'], permissionNamespaces: ['orders'] },
                    { bcId: 'billing', certificateFiles: [files.orders], methods: ['CheckPermission'], permissionNamespaces: ['billing'] },
                ],
            }),
            'duplicate caller': manifest({
                callers: [
                    { bcId: 'orders', certificateFiles: [files.orders], methods: ['CheckPermission'], permissionNamespaces: ['orders'] },
                    { bcId: 'orders', certificateFiles: [files.billing], methods: ['CheckPermission'], permissionNamespaces: ['orders'] },
                ],
            }),
            'machine method without an audience': manifest({}, { methods: ['CheckMachinePermission'] }),
            'audience without the machine method': manifest({}, { machineResource: 'urn:ffs2:bc:orders' }),
            'audience with a wildcard': manifest({}, { methods: ['CheckMachinePermission'], machineResource: 'urn:ffs2:bc:*' }),
            'audience with whitespace': manifest({}, { methods: ['CheckMachinePermission'], machineResource: ' urn:ffs2:bc:orders' }),
            'empty audience': manifest({}, { methods: ['CheckMachinePermission'], machineResource: '' }),
            'audience shared by two callers': manifest({
                callers: [
                    { bcId: 'orders', certificateFiles: [files.orders], methods: ['CheckMachinePermission'], permissionNamespaces: ['orders'], machineResource: 'urn:ffs2:bc:shared' },
                    { bcId: 'billing', certificateFiles: [files.billing], methods: ['CheckMachinePermission'], permissionNamespaces: ['billing'], machineResource: 'urn:ffs2:bc:shared' },
                ],
            }),
            'server key of another certificate': manifest({ serverPrivateKeyFile: files.otherKey }),
            'port out of range': manifest({ listen: { host: '127.0.0.1', port: 70_000 } }),
            'zero concurrency': manifest({ maxConcurrentCalls: 0 }),
        };

        for (const [label, value] of Object.entries(cases)) {
            expect(() => read(value), label).toThrow(MESSAGE);
        }
    });

    it('fails on a relative configuration path and on invalid JSON without echoing them', () => {
        expect(() => readGrpcServerConfiguration({ IAM_GRPC_CONFIGURATION_FILE: 'grpc.json' })).toThrow(MESSAGE);

        const path = write('broken.json', '{ not json');

        expect(() => readGrpcServerConfiguration({ IAM_GRPC_CONFIGURATION_FILE: path })).toThrow(MESSAGE);

        try {
            readGrpcServerConfiguration({ IAM_GRPC_CONFIGURATION_FILE: path });
        } catch (error) {
            expect(String(error)).not.toContain(directory);
        }
    });
});

const readPem = (path: string): string => readFileSync(path, 'utf8');
