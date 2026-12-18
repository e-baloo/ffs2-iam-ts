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

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Test, type TestingModule } from '@nestjs/testing';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createIamModule } from '../app.module';
import { HealthController } from '../health/HealthController';
import { MachineTokenController } from '../adapters/inbound/http/MachineTokenController';
import { IamAuthorizationGrpcServer } from '../adapters/inbound/grpc/IamAuthorizationGrpcServer';
import { createSelfSignedTestCertificate } from '../adapters/inbound/grpc/GrpcTestCertificates';
import { AuditRetentionCleanupScheduler } from '../adapters/outbound/scheduling/AuditRetentionCleanupScheduler';
import { SessionRetentionCleanupScheduler } from '../adapters/outbound/scheduling/SessionRetentionCleanupScheduler';
import { IAM_DI_TOKENS } from '../application/ports/di/tokens';
import type { IamTransactionPort } from '../application/ports/IamTransactionPort';
import { migrateIamSchema } from './migrateIamSchema';
import { DEFAULT_PORTS, IAM_PROCESS_ROLES, type IamProcessRole } from './ProcessRole';
import { startIamProcess } from './startIamProcess';

const ENVIRONMENT_KEYS = [
    'IAM_DATABASE_PATH',
    'IAM_ORGANIZATION_FAKE_BOOTSTRAP',
    'IAM_GRPC_CONFIGURATION_FILE',
    'IAM_CUSTOMER_ACCESS_TOKEN_ISSUER',
    'PORT',
] as const;

describe('IAM process roles (ADR-101)', () => {
    let directory: string;
    let databaseFile: string;
    const original = new Map<string, string | undefined>();
    const opened: TestingModule[] = [];

    const compose = async (role: IamProcessRole): Promise<TestingModule> => {
        const testingModule = await Test.createTestingModule({ imports: [createIamModule(role)] })
            .overrideProvider(IAM_DI_TOKENS.SQLITE_DATABASE_PATH)
            .useValue(databaseFile)
            .compile();

        opened.push(testingModule);

        return testingModule;
    };

    beforeEach(() => {
        directory = mkdtempSync(join(tmpdir(), 'iam-process-roles-'));
        databaseFile = join(directory, 'iam.sqlite');

        for (const key of ENVIRONMENT_KEYS) {
            original.set(key, process.env[key]);
            delete process.env[key];
        }
    });

    afterEach(async () => {
        for (const testingModule of opened.splice(0)) {
            await testingModule.close();
        }

        for (const [key, value] of original) {
            if (value === undefined) {
                delete process.env[key];
            } else {
                process.env[key] = value;
            }
        }

        rmSync(directory, { recursive: true, force: true });
    });

    it('lets only the all-in-one role migrate; the others refuse a database that was not migrated first', async () => {
        for (const role of ['api', 'grpc', 'worker'] as const) {
            await expect(compose(role), role).rejects.toThrow('SQLite migration 1 failed (schema-outdated).');
        }

        migrateIamSchema({ IAM_DATABASE_PATH: databaseFile });

        for (const role of ['api', 'grpc', 'worker'] as const) {
            await expect(compose(role), role).resolves.toBeDefined();
        }

        // Running the migration again is a no-op, and the all-in-one role still migrates a fresh file by itself.
        migrateIamSchema({ IAM_DATABASE_PATH: databaseFile });
        databaseFile = join(directory, 'fresh.sqlite');
        await expect(compose('all')).resolves.toBeDefined();
    });

    it('mounts the business routes only in the roles that serve HTTP and keeps health in every role', () => {
        const controllers = (role: IamProcessRole): unknown[] => Reflect.getMetadata('controllers', createIamModule(role)) ?? [];

        for (const role of IAM_PROCESS_ROLES) {
            expect(controllers(role), role).toContain(HealthController);
        }

        expect(controllers('api')).toContain(MachineTokenController);
        expect(controllers('all')).toContain(MachineTokenController);
        expect(controllers('grpc')).toEqual([HealthController]);
        expect(controllers('worker')).toEqual([HealthController]);
        expect(DEFAULT_PORTS.api).not.toBe(DEFAULT_PORTS.grpc);
        expect(DEFAULT_PORTS.grpc).not.toBe(DEFAULT_PORTS.worker);
    });

    it('runs the schedulers in the worker (and the all-in-one role) only', async () => {
        migrateIamSchema({ IAM_DATABASE_PATH: databaseFile });

        const schedulers = async (role: IamProcessRole) => {
            const testingModule = await compose(role);

            return [testingModule.get(SessionRetentionCleanupScheduler), testingModule.get(AuditRetentionCleanupScheduler)].map(
                scheduler => scheduler !== null
            );
        };

        expect(await schedulers('worker')).toEqual([true, true]);
        expect(await schedulers('all')).toEqual([true, true]);
        expect(await schedulers('api')).toEqual([false, false]);
        expect(await schedulers('grpc')).toEqual([false, false]);
    });

    it('makes the worker not ready when one of its schedulers is failing, and no other role', async () => {
        migrateIamSchema({ IAM_DATABASE_PATH: databaseFile });

        const worker = await compose('worker');
        const monitor = worker.get(IAM_DI_TOKENS.READINESS_MONITOR);

        expect(monitor.evaluate()).toBe(true);
        Object.defineProperty(worker.get(AuditRetentionCleanupScheduler), 'healthy', { get: () => false });
        expect(monitor.evaluate()).toBe(false);

        // The api runs no scheduler, so a failing one cannot exist there; it only depends on the database.
        const api = await compose('api');

        expect(api.get(IAM_DI_TOKENS.READINESS_MONITOR).evaluate()).toBe(true);
        // A grpc process without a manifest never becomes ready.
        expect((await compose('grpc')).get(IAM_DI_TOKENS.READINESS_MONITOR).evaluate()).toBe(false);
    });

    it('seeds the fake Organization projection from the worker only', async () => {
        process.env.IAM_ORGANIZATION_FAKE_BOOTSTRAP = 'true';
        migrateIamSchema({ IAM_DATABASE_PATH: databaseFile });

        const seeded = async (role: IamProcessRole): Promise<unknown> => {
            const testingModule = await compose(role);

            await testingModule.init();

            return testingModule
                .get(IAM_DI_TOKENS.SQLITE_RUNTIME)
                .runInTransaction((transaction: IamTransactionPort) => transaction.organizationSync.findCheckpoint('fake-organization')?.watermark);
        };

        expect(await seeded('api')).toBeUndefined();
        expect(await seeded('grpc')).toBeUndefined();
        expect(await seeded('worker')).toBe(1);
    });

    it('answers 503 without detail on /health/ready once the database cannot be read, and stays alive', async () => {
        migrateIamSchema({ IAM_DATABASE_PATH: databaseFile });
        process.env.IAM_DATABASE_PATH = databaseFile;

        const port = await freePort();

        process.env.PORT = String(port);

        const app = await startIamProcess('worker');

        try {
            const ready = () => fetch(`http://127.0.0.1:${port}/health/ready`);

            expect((await ready()).status).toBe(200);
            app.get(IAM_DI_TOKENS.SQLITE_RUNTIME).onApplicationShutdown();

            const refused = await ready();

            expect(refused.status).toBe(503);
            expect(refused.headers.get('cache-control')).toBe('no-store');
            expect(await refused.json()).toEqual({ status: 'not-ready' });
            expect((await fetch(`http://127.0.0.1:${port}/health/live`)).status).toBe(200);
        } finally {
            await app.close();
        }
    });

    it('reads the gRPC manifest only in the role that binds the port', async () => {
        const server = createSelfSignedTestCertificate({ commonName: 'iam', dnsNames: ['localhost'] });
        const caller = createSelfSignedTestCertificate({ commonName: 'crm' });
        const write = (name: string, content: string): string => {
            const path = join(directory, name);

            writeFileSync(path, content, { mode: 0o600 });

            return path;
        };

        process.env.IAM_GRPC_CONFIGURATION_FILE = write(
            'grpc.json',
            JSON.stringify({
                version: 1,
                serverCertificateFile: write('server.pem', server.certificatePem),
                serverPrivateKeyFile: write('server.key', server.privateKeyPem),
                callers: [
                    { bcId: 'crm', certificateFiles: [write('crm.pem', caller.certificatePem)], methods: ['CheckPermission'], permissionNamespaces: ['crm'] },
                ],
            })
        );
        migrateIamSchema({ IAM_DATABASE_PATH: databaseFile });

        // The same environment: the api and worker processes ignore the manifest, the grpc process insists on it
        // (here without the customer session services it decides with, so it refuses rather than half-start).
        for (const role of ['api', 'worker'] as const) {
            expect((await compose(role)).get(IamAuthorizationGrpcServer), role).toBeNull();
        }

        await expect(compose('grpc')).rejects.toThrow('The IAM gRPC transport requires the customer session configuration.');
        await expect(compose('all')).rejects.toThrow('The IAM gRPC transport requires the customer session configuration.');
    });

    it('starts each role on its own port with the health routes, and the business routes only in the api', async () => {
        migrateIamSchema({ IAM_DATABASE_PATH: databaseFile });
        process.env.IAM_DATABASE_PATH = databaseFile;

        for (const role of ['api', 'grpc', 'worker'] as const) {
            const port = await freePort();

            process.env.PORT = String(port);

            const app = await startIamProcess(role);

            try {
                const get = async (path: string) => (await fetch(`http://127.0.0.1:${port}${path}`)).status;

                expect(await get('/health/live'), role).toBe(200);
                // A grpc process without a manifest has nothing to serve and is never ready (ADR-102).
                expect(await get('/health/ready'), role).toBe(role === 'grpc' ? 503 : 200);
                expect(await get('/api-docs/openapi.json'), role).toBe(role === 'api' ? 200 : 404);
            } finally {
                await app.close();
            }
        }

        process.env.PORT = '70000';
        await expect(startIamProcess('worker')).rejects.toThrow('PORT must be an integer from 1 to 65535.');
    });
});

const freePort = (): Promise<number> =>
    new Promise((resolve, reject) => {
        const probe = createServer();

        probe.once('error', reject);
        probe.listen(0, '127.0.0.1', () => {
            const address = probe.address();

            probe.close(() => (typeof address === 'object' && address !== null ? resolve(address.port) : reject(new Error('No port.'))));
        });
    });
